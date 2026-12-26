// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Policy classify entries (guard-classification §6.8, PR-10).
//
// Where the entries live. Extend compiles each entry to a row of the table
// format with the id policy:<layer>/<n> and keeps the rows of a layer in a
// program row named "policy:<layer>" that it appends to Table.Programs
// without registering it by name. AllowDowngrade appends a row named
// "allow_downgrade:<layer>" whose single entry carries the id of the
// built-in entry. MatchEntry and MatchCommand remain built-in-only: neither
// sees these rows. Classify applies them through segState.table, which calls
// MatchPolicy and retains a separate built-in result for the downgrade check.
// MatchPolicy tries the policy rows before the built-in entries, higher layers
// first, and applies the rule. This evaluates policies first but does not
// insert them into each program's entry list as described in §6.8. The appended
// rows are never changed afterwards, which is what lets Clone share them.
//
// What an entry can say in this release: a program or sub-command pattern is
// a literal word, "*" or "prefix*", as in the table's sub member; a program
// pattern containing "/" is compared with the program word as written
// (./ops/deploy), any other with the base name (policy-language A.3.2); an
// args_match pattern is a glob of "*" and "?" over one word. Anything else
// is refused by Extend, never read loosely.

// Limits of the policy entries of one layer.
const (
	maxPolicyEntries  = 256 // entries in one call of Extend
	maxPolicyPatterns = 64  // patterns in one member of an entry
	maxPolicyPattern  = 512 // bytes in one pattern (the policy schema's maxLength)
	maxPolicyGrants   = 256 // distinct (entry, receiving layer) permissions per table
)

const (
	policyRowPrefix = "policy:"
	grantRowPrefix  = "allow_downgrade:"
	rejectedPrefix  = "rejected_classify:"
)

// Errors of Extend, AllowDowngrade and Overlaps. None carries policy text.
var (
	errExtendShared = errors.New("classify: the table of Builtin is shared and cannot be extended; extend a Clone")
	errExtendLayer  = errors.New("classify: the layer is unknown, was extended before, or has more than 256 entries")
	errPolicyEntry  = errors.New("classify: program, subcommand, args_match, class or tags are missing, unknown or outside the supported patterns")
	errGrant        = errors.New("classify: a downgrade permission needs an entry id, a known layer and only lower layers to permit")
	errGrantLimit   = errors.New("classify: downgrade permissions exceed the limit of 256")
)

// PolicyEntry is one entry of a policy's classify list
// (policy-language A.2.1, schema classify_entry), with the layer-neutral
// members only.
type PolicyEntry struct {
	// Program lists patterns for the effective program: a literal word, "*"
	// or "prefix*". A pattern containing "/" is compared with the program
	// word as written and must end in a name; any other with the base name.
	// At least one.
	Program []string
	// Subcommand lists patterns for the words that follow the program and
	// its global options: one or more words separated by one blank, each a
	// literal word, "*" (a word that is not an option) or "prefix*". None
	// means every command line of the program.
	Subcommand []string
	// ArgsMatch lists globs ("*" any text, "?" one character); the entry
	// matches when a word after the sub-command matches one of them. None
	// is no condition.
	ArgsMatch []string
	Class     Class
	Tags      []string
}

// Overlap is one built-in publish or outbound entry whose command lines a
// policy entry's pattern can also match.
type Overlap struct {
	Program    string // the program of the built-in row, as the table names it
	Subcommand string // sub-command words that both patterns match
	Entry      string // the id of the built-in entry, or "default:<program>"
	Class      Class  // its class: publish or outbound
	Lowers     bool   // the policy entry assigns a lower class
}

// classRank is the rank of §6.6: read 0 < local 1 < unknown 2 < publish 3 <
// outbound 4; -1 for anything else.
func classRank(c Class) int {
	return slices.Index([]Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound}, c)
}

// policyLayerRank orders the layers that carry policy, highest authority
// first (policy-language A.2); -1 for anything else, the built-in layer
// included.
func policyLayerRank(layer string) int {
	return slices.Index([]string{"org", "system", "team", "repo", "user"}, layer)
}

// Clone returns a copy of the table that Extend and AllowDowngrade may
// change without changing t. The rows are shared, not copied.
func (t *Table) Clone() *Table {
	c := *t
	c.Programs = slices.Clone(t.Programs)
	return &c
}

// policyRows returns the rows that Extend and AllowDowngrade appended: the
// rows at the end of Programs that are not registered by name and carry the
// name prefix of a policy or a permission row. Any other row ends the run, so
// a row of the table is never taken for a policy row.
func (t *Table) policyRows() []*progRow {
	i := len(t.Programs)
	for i > 0 {
		p := t.Programs[i-1]
		if t.byName[p.Program] == p || !strings.HasPrefix(p.Program, policyRowPrefix) && !strings.HasPrefix(p.Program, grantRowPrefix) {
			break
		}
		i--
	}
	return t.Programs[i:]
}

// shared reports whether t is the one table of Builtin.
func (t *Table) shared() bool {
	b, _ := Builtin()
	return b == t
}

// Extend adds the classify entries of one policy layer ("org", "system",
// "team", "repo" or "user") to the table. Entry n of the list, counted from
// 1, gets the id policy:<layer>/<n>. MatchPolicy tries the entries before
// the built-in entries of their program, the layers in order of authority
// whatever the order of the calls, and the entries of a layer in list order.
//
// An error adds nothing: an unknown or repeated layer, more entries or
// patterns than the limits, an unknown class or tag, a pattern this release
// cannot compile, or the shared table of Builtin as receiver. The error
// names the position of the entry, never its text.
//
// Extend and AllowDowngrade change the table: call them before the table is
// used, not while another goroutine reads it.
func (t *Table) Extend(entries []PolicyEntry, layer string) error {
	if t.shared() {
		return errExtendShared
	}
	rows, rank := t.policyRows(), policyLayerRank(layer)
	name := policyRowPrefix + layer
	if rank < 0 || len(entries) > maxPolicyEntries || slices.ContainsFunc(rows, func(p *progRow) bool { return p.Program == name }) {
		return errExtendLayer
	}
	row := &progRow{Program: name}
	row.base = row
	for i := range entries {
		e, err := compilePolicyEntry(&entries[i], fmt.Sprintf("%s/%d", name, i+1))
		if err != nil {
			return fmt.Errorf("classify: policy entry %d of layer %s: %w", i+1, layer, err)
		}
		row.Entries = append(row.Entries, e)
	}
	at := len(t.Programs) // before the first row of a lower layer
	for i, p := range rows {
		if l, ok := strings.CutPrefix(p.Program, policyRowPrefix); ok && policyLayerRank(l) > rank {
			at = len(t.Programs) - len(rows) + i
			break
		}
	}
	t.Programs = slices.Insert(t.Programs, at, row)
	return nil
}

// AllowDowngrade records that layer from permits the layers by to lower the
// class of the built-in entry with the id entry (§6.8 rule 2; in the policy,
// allow_classify_downgrade). Every layer of by must be lower than from;
// otherwise nothing is recorded and the result is an error. The id is not
// checked against the table: a permission for an id that no built-in entry
// has permits nothing. At most 256 receiving layers may be supplied per
// call and at most 256 distinct (entry, receiving layer) permissions may
// be stored per table. Repeated permissions are idempotent, even at capacity;
// a call exceeding either limit records nothing.
func (t *Table) AllowDowngrade(from, entry string, by ...string) error {
	if t.shared() {
		return errExtendShared
	}
	if len(by) > maxPolicyGrants {
		return errGrantLimit
	}
	rank := policyLayerRank(from)
	if rank < 0 || entry == "" || len(entry) > maxPolicyPattern || len(by) == 0 ||
		slices.ContainsFunc(by, func(l string) bool { return policyLayerRank(l) <= rank }) {
		return errGrant
	}
	count := 0
	for _, p := range t.policyRows() {
		if strings.HasPrefix(p.Program, grantRowPrefix) {
			count++
		}
	}
	var pending []string
	for _, l := range by {
		if !slices.Contains(pending, l) && !t.DowngradeAllowed(entry, l) {
			pending = append(pending, l)
		}
	}
	if count+len(pending) > maxPolicyGrants {
		return errGrantLimit
	}
	for _, l := range pending {
		row := &progRow{Program: grantRowPrefix + l, Entries: []*entryRow{{ID: entry, When: &when{}}}}
		row.base = row
		t.Programs = append(t.Programs, row)
	}
	return nil
}

// DowngradeAllowed reports whether a higher layer permits layer to lower the
// built-in entry with the id entry.
func (t *Table) DowngradeAllowed(entry, layer string) bool {
	name := grantRowPrefix + layer
	return slices.ContainsFunc(t.policyRows(), func(p *progRow) bool { return p.Program == name && p.Entries[0].ID == entry })
}

// MatchPolicy is MatchEntry with the policy entries of Extend (§6.8). It
// computes the built-in verdict and the first policy entry that matches the
// program and the words after its global options, and returns:
//
//   - the built-in verdict, when no policy entry matches;
//   - the built-in verdict with Rule "rejected_classify:<policy entry id>",
//     when the built-in class is publish or outbound, the entry's class is
//     lower, and no AllowDowngrade names the built-in rule for the entry's
//     layer. No later policy entry is tried;
//   - otherwise the entry's class with Rule "<policy entry id>", the
//     built-in tags followed by the entry's tags that are new (a tag is
//     never removed), and the built-in Cwd, Writes and Subcommand (the words
//     the entry's subcommand matched when the built-in verdict has none).
//
// The comparison includes built-in publish/outbound raises from §6.6.
// Classify still applies scope and structural raises to the final segment.
//
// program is the effective program word, as a base name or as written
// (./ops/deploy). The built-in entries and the program patterns without "/"
// see its base name; a program pattern containing "/" sees the word as
// written.
func (t *Table) MatchPolicy(program string, args []string) EntryMatch {
	word := program
	if strings.Contains(word, "/") || programName(word) == ProgramDynamic {
		program = programName(word)
	}
	m, matched, mp := t.matchEntry(program, args)
	rows := t.policyRows()
	if len(rows) == 0 || program == "" || program == ProgramNone || program == ProgramDynamic {
		return m
	}
	row := t.byName[program]
	for i := 0; row == nil && i < len(t.patterns); i++ {
		if strings.HasPrefix(program, strings.TrimSuffix(t.patterns[i].Program, "*")) {
			row = t.patterns[i]
		}
	}
	c, n := cmdline{slash: program == "cmd" || program == "cmd.exe", base: &progRow{}}, 0
	if row != nil {
		c.base, c.frozen = row.base, row.FrozenOptions
		n, _ = c.globals(args)
	}
	words := append([]string{program}, args[n:]...)
	programMatches := func(alts string) bool {
		for p := range strings.SplitSeq(alts, "|") {
			targets := []string{program}
			if strings.Contains(p, "/") {
				targets = []string{word}
			} else if row != nil && row.AliasOf != "" {
				targets = append(targets, row.base.Program)
			}
			prefix, star := strings.CutSuffix(p, "*")
			for _, target := range targets {
				if star && !c.isOption(target) && strings.HasPrefix(target, prefix) || !star && p == target {
					return true
				}
			}
		}
		return false
	}
	for _, r := range rows {
		layer, isPolicy := strings.CutPrefix(r.Program, policyRowPrefix)
		if !isPolicy {
			continue
		}
		for _, e := range r.Entries {
			if !programMatches(e.Sub[0]) {
				continue
			}
			k, ok := c.matchSub(e.Sub[1:], words[1:])
			k++
			used := make([]int, k)
			for i := range used {
				used[i] = i
			}
			if !ok {
				// The program already matched, including aliases. Keep it as
				// the first word so the table matcher skips intervening options.
				// Protective entries consider both arities of unknown options.
				pattern := &entryRow{Sub: append([]string{"*"}, e.Sub[1:]...), Class: e.Class, When: e.When}
				k, used, ok = c.matchEntrySub(pattern, words)
			}
			// res[3] was compiled by Extend and is only read here.
			if !ok || e.res[3] != nil && !slices.ContainsFunc(words[k:], e.res[3].MatchString) {
				continue
			}
			m = t.policyBuiltinFloor(program, args, m, matched, mp)
			if classRank(e.Class) < classRank(m.Class) && classRank(m.Class) >= classRank(ClassPublish) && !t.DowngradeAllowed(m.Rule, layer) {
				m.Rule = rejectedPrefix + e.ID
				return m
			}
			// Clip: an append never writes into storage another verdict shares.
			m.Rule, m.Class, m.Tags = e.ID, e.Class, slices.Clip(m.Tags)
			for _, tag := range e.Tags {
				if !slices.Contains(m.Tags, tag) {
					m.Tags = append(m.Tags, tag)
				}
			}
			if m.Subcommand == "" {
				var sub []string
				for _, i := range used[1:] {
					sub = append(sub, words[i])
				}
				m.Subcommand = strings.Join(sub, " ")
			}
			return m
		}
	}
	return m
}

// policyBuiltinFloor reuses Classify's built-in evaluation without policies.
// Scope raises reach at most unknown, so an empty scope suffices to find
// publish/outbound floors. This preserves the entry metadata for Classify's
// subsequent evaluation with the real scope and structural information.
func (t *Table) policyBuiltinFloor(program string, args []string, m EntryMatch, matched *entryRow, mp parsed) EntryMatch {
	s := segState{c: &scopeClassifier{t: t, sc: &Scope{}}, e: &Effective{Program: program, Args: args}}
	s.raise(s.builtin(m, matched, mp))
	if classRank(s.res.Class) >= classRank(ClassPublish) {
		m.Class = s.res.Class
	}
	return m
}

// Overlaps returns the built-in publish and outbound entries whose command
// lines the pattern of e can also match, in table order. It is the check
// behind the load-time warning of §6.8 rule 2 and, for the rows with Lowers
// and without DowngradeAllowed for the entry's layer, behind POL-E027.
//
// The check compares programs and sub-command patterns only. It ignores the
// conditions (when) of the built-in entry, the args_match of e and the
// order of the built-in entries, so it can name an entry that no command
// line of e reaches. It enumerates declared publish/outbound entries and
// defaults, not runtime verdicts: classes produced by raise rules or
// detectors of §6.6 are outside this check. Callers must retain the runtime
// downgrade check in MatchPolicy even when Overlaps returns no rows.
func (t *Table) Overlaps(e PolicyEntry) ([]Overlap, error) {
	row, err := compilePolicyEntry(&e, "")
	if err != nil {
		return nil, err
	}
	seqs := [][]string{nil}
	if len(row.Sub) > 1 {
		seqs = seqs[:0]
		for alt := range strings.SplitSeq(row.Sub[1], "|") {
			seqs = append(seqs, strings.Split(alt, " "))
		}
	}
	var out []Overlap
	for _, p := range t.Programs[:len(t.Programs)-len(t.policyRows())] {
		if !slices.ContainsFunc(e.Program, func(pattern string) bool {
			// A path prefix's star can consume directories and any built-in
			// name: /usr/b* reaches /usr/bin/git. Keep every program as a
			// candidate; sub-command intersection still filters its entries.
			if strings.Contains(pattern, "/") && strings.HasSuffix(pattern, "*") {
				return true
			}
			_, ok := patternsMeet(pattern[strings.LastIndexByte(pattern, '/')+1:], p.Program) // a path by its name
			if !ok && !strings.Contains(pattern, "/") && p.AliasOf != "" {
				_, ok = patternsMeet(pattern, p.base.Program)
			}
			return ok
		}) {
			continue
		}
		add := func(id string, class Class, sub []string) {
			for _, seq := range seqs {
				if w, ok := subsMeet(seq, sub); ok && classRank(class) >= classRank(ClassPublish) {
					out = append(out, Overlap{p.Program, strings.Join(w, " "), id, class, classRank(e.Class) < classRank(class)})
					return
				}
			}
		}
		for _, list := range [2][]*entryRow{p.ExtraEntries, p.base.Entries} {
			for _, b := range list {
				add(b.ID, b.Class, b.Sub)
			}
		}
		add("default:"+p.base.Program, p.base.Default, nil)
	}
	return out, nil
}

// patternsMeet reports whether some word matches both patterns, each a
// literal word or "prefix*", and returns the narrower of the two.
func patternsMeet(a, b string) (string, bool) {
	pa, starA := strings.CutSuffix(a, "*")
	pb, starB := strings.CutSuffix(b, "*")
	switch {
	case starA && starB && strings.HasPrefix(pa, pb), starB && !starA && strings.HasPrefix(a, pb):
		return a, true
	case starA:
		return b, strings.HasPrefix(pb, pa)
	}
	return a, !starB && a == b
}

// subsMeet reports whether some run of words matches both seq, the word
// patterns of one policy sub-command, and sub, the sub member of a table
// entry, each as a prefix; it returns such a run with the narrower pattern
// at each position.
func subsMeet(seq, sub []string) ([]string, bool) {
	if len(sub) == 0 {
		return seq, true
	}
next:
	for alt := range strings.SplitSeq(sub[0], "|") {
		words := strings.Split(alt, " ")
		for i := range min(len(words), len(seq)) {
			w, ok := patternsMeet(seq[i], words[i])
			if !ok {
				continue next
			}
			words[i] = w
		}
		if rest, ok := subsMeet(seq[min(len(words), len(seq)):], sub[1:]); ok {
			return append(words, rest...), true
		}
	}
	return nil, false
}

// compilePolicyEntry compiles e to a row of the table format: sub holds the
// alternatives of the program, then those of the sub-command; args_match
// becomes when.any_word_matches. The row is compiled before it is returned.
func compilePolicyEntry(e *PolicyEntry, id string) (*entryRow, error) {
	tags := []string{"destructive", "install", "credential_access", "network", "privilege", "indirection", "self_modify", "history_rewrite"}
	if classRank(e.Class) < 0 || slices.ContainsFunc(e.Tags, func(tag string) bool { return !slices.Contains(tags, tag) }) ||
		len(e.Program) == 0 || max(len(e.Program), len(e.Subcommand), len(e.ArgsMatch)) > maxPolicyPatterns {
		return nil, errPolicyEntry
	}
	// word accepts a literal word or "prefix*" without the characters that
	// the glob dialect (§4.5) or the sub member give a meaning to.
	word := func(w string) bool {
		return w != "" && !strings.ContainsAny(strings.TrimSuffix(w, "*"), "*?[]{}\\| ")
	}
	sized := func(p string) bool { return p != "" && len(p) <= maxPolicyPattern }
	for _, p := range e.Program {
		if !sized(p) || !word(p) || strings.HasSuffix(p, "/") {
			return nil, errPolicyEntry
		}
	}
	for _, p := range e.Subcommand {
		if !sized(p) || slices.ContainsFunc(strings.Split(p, " "), func(w string) bool { return !word(w) }) {
			return nil, errPolicyEntry
		}
	}
	row := &entryRow{ID: id, Sub: []string{strings.Join(e.Program, "|")}, When: &when{}, Class: e.Class, Tags: slices.Clone(e.Tags)}
	if len(e.Subcommand) > 0 {
		row.Sub = append(row.Sub, strings.Join(e.Subcommand, "|"))
	}
	if len(e.ArgsMatch) > 0 {
		alts := make([]string, len(e.ArgsMatch))
		for i, p := range e.ArgsMatch {
			if !sized(p) || strings.ContainsAny(p, "[]{}\\ ") {
				return nil, errPolicyEntry
			}
			p = strings.ReplaceAll(regexp.QuoteMeta(p), `\?`, ".")
			alts[i] = strings.ReplaceAll(p, `\*`, ".*")
		}
		row.When.AnyWordMatches = "(?s)^(?:" + strings.Join(alts, "|") + ")$"
	}
	if row.compile() != nil {
		return nil, errPolicyEntry
	}
	return row, nil
}
