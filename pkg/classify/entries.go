// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"slices"
	"strings"
)

// EntryMatch is the table's verdict for one segment: the first entry of the
// program, in file order, whose sub and when match (guard-classification
// §6.6 rule 2, §6.7). The raise rules of §6.6 are not applied, except that a
// write option of a read entry gives local.
type EntryMatch struct {
	Program    string // the effective program as given
	Subcommand string // the matched sub-command words that are not options, separated by a space
	// Rule is the id of the selected entry; "default:<program>" when the
	// program's default applied; "invalid:<id>" when an expression of the
	// entry does not compile; empty when the table has no verdict.
	Rule   string
	Class  Class    // the class of the entry; ClassUnknown when nothing matched
	Tags   []string // the tags of the entry, in table order
	Cwd    string   // cwd_option value; repeated Git -C values are composed
	Writes []string // the values of the write options present
}

// MatchCommand unwraps command and returns one verdict per effective
// segment in source order, the segments of a shell body after their shell.
// An error (a *SyntaxError or a *LimitError) means the command was not
// assessed: the result is nil, never an empty verdict.
func (t *Table) MatchCommand(command string) ([]EntryMatch, error) {
	effs, err := Unwrap(command)
	if err != nil {
		return nil, err
	}
	var out []EntryMatch
	var walk func(es []Effective)
	walk = func(es []Effective) {
		for i := range es {
			out = append(out, t.MatchEntry(es[i].Program, es[i].Args))
			walk(es[i].Inner)
		}
	}
	walk(effs)
	return out, nil
}

// MatchEntry selects the entry for a program and the words after it. The
// doc comment of Table defines the matching. A program without a row, or
// without a matching entry and without a default, is ClassUnknown with no
// rule; an entry whose sub matches and whose expression does not compile is
// ClassUnknown and ends the search, so that it never falls through to a
// later entry.
func (t *Table) MatchEntry(program string, args []string) EntryMatch {
	m, _, _ := t.matchEntry(program, args)
	return m
}

// matchEntry is MatchEntry that also returns the entry that matched and the
// words after its sub-command, as the entry reads them; nil when none did.
func (t *Table) matchEntry(program string, args []string) (EntryMatch, *entryRow, parsed) {
	m := EntryMatch{Program: program, Class: ClassUnknown}
	row := t.byName[program]
	for i := 0; row == nil && i < len(t.patterns); i++ {
		if strings.HasPrefix(program, strings.TrimSuffix(t.patterns[i].Program, "*")) {
			row = t.patterns[i]
		}
	}
	if row == nil {
		return m, nil, parsed{}
	}
	c := cmdline{slash: program == "cmd" || program == "cmd.exe", base: row.base, frozen: row.FrozenOptions}
	n := 0
	n, m.Cwd = c.globals(args)
	words := args[n:]
	for _, list := range [2][]*entryRow{row.ExtraEntries, row.base.Entries} {
		for _, e := range list {
			k, used, ok := c.matchEntrySub(e, words)
			if !ok {
				continue
			}
			if e.compile() != nil {
				m.Rule = "invalid:" + e.ID
				return m, nil, parsed{}
			}
			p := c.parse(e, words, k, used)
			if !c.holds(e, &p) {
				continue
			}
			m.Rule, m.Class, m.Subcommand = e.ID, e.Class, strings.Join(p.sub, " ")
			if len(e.Tags) > 0 {
				m.Tags = slices.Clone(e.Tags)
			}
			for _, wo := range e.WriteOptions {
				for _, o := range p.opts {
					if !wo.applies(word0(p.sub)) || !o.is(wo.Opt) {
						continue
					}
					if m.Class == ClassRead {
						m.Class = ClassLocal // §6.6 rule 2.4 without the scope
					}
					if wo.Target == "value" && o.hasValue {
						m.Writes = append(m.Writes, o.value)
					}
				}
			}
			return m, e, p
		}
	}
	if row.base.Default != "" {
		m.Rule, m.Class = "default:"+row.base.Program, row.base.Default
	}
	return m, nil, parsed{}
}

// cmdline is what matching needs to know about the program.
type cmdline struct {
	slash  bool     // cmd: a word that begins with "/" is an option
	base   *progRow // the row whose options and entries apply
	frozen []string // frozen_options of the row that was named
}

// option is one option word.
type option struct {
	word, name, value string
	hasValue          bool
	cluster           string // short option letters, excluding an attached value
}

// is reports whether the option is name, or a cluster with that letter.
func (o option) is(name string) bool {
	return o.name == name || len(name) == 2 && name[0] == '-' && strings.IndexByte(o.cluster, name[1]) >= 0
}

// parsed is the view of the words after the sub-command that when reads.
type parsed struct {
	sub  []string // the matched sub-command words that are not options
	rest []string // every word after the sub-command
	opts []option // the options before "--"
	args []string // the words that are neither an option nor its value
	run  []string // sub and the words after it up to the first option
}

func word0(ws []string) string {
	if len(ws) == 0 {
		return ""
	}
	return ws[0]
}

func (c *cmdline) isOption(w string) bool {
	return len(w) > 1 && (w[0] == '-' || c.slash && w[0] == '/')
}

// splitOption reads the option at ws[0] and returns the number of words it
// takes: two when a declared value option takes the next word.
func splitOption(ws []string, takesValue func(string) bool) (option, int) {
	w := ws[0]
	o, k := option{word: w, name: w}, strings.IndexByte(w, '=')
	short := len(w) > 2 && w[0] == '-' && w[1] != '-'
	switch {
	case takesValue(w):
		if len(ws) > 1 {
			o.value, o.hasValue = ws[1], true
			return o, 2
		}
	case k > 0 && takesValue(w[:k]):
		o.name, o.value, o.hasValue = w[:k], w[k+1:], true
	case short:
		for i := 1; i < len(w); i++ {
			name := "-" + w[i:i+1]
			if !takesValue(name) {
				continue
			}
			o.name, o.cluster = name, w[1:i+1]
			if i+1 < len(w) {
				o.value, o.hasValue = w[i+1:], true
			} else if len(ws) > 1 {
				o.value, o.hasValue = ws[1], true
				return o, 2
			}
			return o, 1
		}
		if k > 0 {
			o.name, o.value, o.hasValue = w[:k], w[k+1:], true
		} else {
			o.cluster = w[1:]
		}
	case k > 0:
		o.name, o.value, o.hasValue = w[:k], w[k+1:], true
	}
	return o, 1
}

// globals consumes the global options before the sub-command. It returns
// the number of words consumed and the effective cwd_option path. Git -C
// composes relative values; absolute values reset it and empty values do
// nothing. Keep dot components: cleaning them could change symlink traversal.
func (c *cmdline) globals(args []string) (n int, cwd string) {
	g := c.base.GlobalOptions
	for n < len(args) && c.isOption(args[n]) {
		o, used := splitOption(args[n:], func(name string) bool { return slices.Contains(g.Value, name) })
		if !slices.Contains(g.Value, o.name) && !slices.Contains(g.Flag, o.word) {
			break
		}
		if o.hasValue && o.name == c.base.CwdOption {
			switch {
			case c.base.Program != "git", strings.HasPrefix(o.value, "/"), cwd == "":
				cwd = o.value
			case o.value != "":
				cwd = strings.TrimSuffix(cwd, "/") + "/" + o.value
			}
		}
		n += used
	}
	return n, cwd
}

// matchSub matches the sub patterns against the start of words and returns
// the number of words they cover.
func (c *cmdline) matchSub(sub, words []string) (int, bool) {
	n := 0
	for _, pattern := range sub {
		k := c.matchAlts(pattern, words[n:])
		if k == 0 {
			return 0, false
		}
		n += k
	}
	return n, true
}

// matchAlts returns the number of words at the start of words that the
// first matching alternative of pattern covers, and 0 when none matches.
func (c *cmdline) matchAlts(pattern string, words []string) int {
	for more := true; more; {
		var alt, word string
		alt, pattern, more = strings.Cut(pattern, "|")
		k, ok := 0, true
		for ; ok && alt != ""; k++ {
			word, alt, _ = strings.Cut(alt, " ")
			prefix, star := strings.CutSuffix(word, "*")
			switch {
			case k >= len(words):
				ok = false
			case star:
				ok = !c.isOption(words[k]) && strings.HasPrefix(words[k], prefix)
			default:
				ok = word == words[k]
			}
		}
		if ok && k > 0 {
			return k
		}
	}
	return 0
}

// matchEntrySub matches non-option words, preserving source indices so when
// conditions still see intervening options. Literal option patterns remain
// supported. Unknown leading options are not skipped: their values could
// otherwise masquerade as a read sub-command.
func (c *cmdline) matchEntrySub(e *entryRow, words []string) (int, []int, bool) {
	var used []int
	n, ended := 0, false
	for _, pattern := range e.Sub {
		at, end, ok := c.findAlts(e, pattern, words, n, ended)
		if !ok {
			return 0, nil, false
		}
		used = append(used, at...)
		n, ended = at[len(at)-1]+1, end
	}
	return n, used, true
}

// findAlts tries alternatives in file order, starting each at the same
// word and option-terminator state.
func (c *cmdline) findAlts(e *entryRow, pattern string, words []string, from int, ended bool) ([]int, bool, bool) {
	for _, alt := range strings.Split(pattern, "|") {
		var at []int
		next, end := from, ended
		for _, w := range strings.Fields(alt) {
			i, nextEnd, ok := c.findWord(e, w, words, next, end)
			if !ok {
				at = nil
				break
			}
			at, next, end = append(at, i), i+1, nextEnd
		}
		if len(at) > 0 {
			return at, end, true
		}
	}
	return nil, ended, false
}

// findWord skips declared options with their values, or unknown flags. For
// a protective entry only, an unknown option may also consume one operand:
// its arity is absent from the table, so either interpretation can match.
// After -- every word is an operand, even one beginning with a dash.
func (c *cmdline) findWord(e *entryRow, w string, words []string, from int, ended bool) (int, bool, bool) {
	prefix, star := strings.CutSuffix(w, "*")
	takes := func(name string) bool { return e.takesValue(c.base, name, word0(words)) }
	possibleValue := false
	for i := from; i < len(words); {
		isOpt := !ended && c.isOption(words[i])
		if (star && !isOpt && strings.HasPrefix(words[i], prefix)) || (!star && words[i] == w) {
			return i, ended, true
		}
		if from == 0 || ended {
			break
		}
		if !isOpt {
			if !possibleValue {
				break
			}
			possibleValue = false
			i++
			continue
		}
		if words[i] == "--" {
			ended, possibleValue = true, false
			i++
			continue
		}
		o, used := splitOption(words[i:], takes)
		possibleValue = e.Class != ClassRead && !o.hasValue && !takes(o.name) && !slices.Contains(c.base.GlobalOptions.Flag, o.name)
		i += used
	}
	return 0, ended, false
}

// isScriptOption reports whether the option name carries a script: sed -e
// and --expression, gawk -e and --source. An entry with script_matches or
// script_has_write_command reads its value as a script.
func isScriptOption(name string) bool {
	switch name {
	case "-e", "--expression", "--source":
		return true
	}
	return false
}

// takesValue reports whether the entry or the program declares the option
// name to take a value.
func (e *entryRow) takesValue(base *progRow, name, sub0 string) bool {
	if slices.Contains(base.GlobalOptions.Value, name) || slices.Contains(e.ValueOptions, name) || slices.Contains(e.TargetOption, name) {
		return true
	}
	if isScriptOption(name) && (e.hasScript() || slices.ContainsFunc(base.Entries, (*entryRow).hasScript)) {
		return true
	}
	if _, ok := e.When.OptionValue[name]; ok {
		return true
	}
	for _, list := range [2][]pathOption{e.WriteOptions, e.ReadOptions} {
		for _, o := range list {
			if o.Opt == name && o.Target == "value" && o.applies(sub0) {
				return true
			}
		}
	}
	return false
}

// hasScript lets every entry parse script option values consistently,
// including entries that check flags before a script condition is tried.
func (e *entryRow) hasScript() bool {
	return e.When.ScriptHasWrite || e.When.ScriptMatches != ""
}

// applies reports whether the option row holds for the sub-command.
func (o pathOption) applies(sub0 string) bool {
	return o.OnlySub == nil || slices.Contains(o.OnlySub, sub0)
}

// parse splits the words for entry e: the words at the indices used are the
// sub-command; the other words up to k and every word after k are the rest,
// in order.
func (c *cmdline) parse(e *entryRow, words []string, k int, used []int) parsed {
	var p parsed
	for i, w := range words[:k] {
		switch {
		case !slices.Contains(used, i):
			p.rest = append(p.rest, w)
		case !c.isOption(w):
			p.sub = append(p.sub, w)
		}
	}
	p.rest = append(p.rest, words[k:]...)
	// sub and args share one array, whose start is run: the sub-command words
	// and the words before the first option. Only "--" adds an option word to
	// args, so the sizes are known.
	opts := c.options(p.rest)
	var buf []string
	if n := len(p.sub) + len(p.rest) - opts; n > 0 {
		buf = append(make([]string, 0, n), p.sub...)
	}
	if opts > 0 {
		p.opts = make([]option, 0, opts)
	}
	sub0, known := word0(p.sub), map[string]bool{}
	takes := func(name string) bool { // takesValue, once per name
		v, ok := known[name]
		if !ok {
			v = e.takesValue(c.base, name, sub0)
			known[name] = v
		}
		return v
	}
	run := len(p.sub)
	for i, inRun := 0, true; i < len(p.rest); {
		w := p.rest[i]
		switch {
		case !c.isOption(w):
			if buf = append(buf, w); inRun {
				run++
			}
			i++
		case w == "--":
			buf = append(buf, p.rest[i+1:]...)
			i = len(p.rest)
		default:
			o, used := splitOption(p.rest[i:], takes)
			p.opts = append(p.opts, o)
			i += used
		}
		inRun = inRun && !c.isOption(w)
	}
	if len(buf) > len(p.sub) {
		p.args = buf[len(p.sub):len(buf):len(buf)]
	}
	if run > 0 {
		p.run = buf[:run:run]
	}
	return p
}

// options returns the number of option words in words.
func (c *cmdline) options(words []string) int {
	n := 0
	for _, w := range words {
		if c.isOption(w) {
			n++
		}
	}
	return n
}

// holds evaluates the when conditions of e as the doc comment of Table
// defines them.
func (c *cmdline) holds(e *entryRow, p *parsed) bool {
	w := e.When
	has := func(list []string) bool {
		return slices.ContainsFunc(p.opts, func(o option) bool { return slices.ContainsFunc(list, o.is) })
	}
	named := func(lists ...[]string) func(option) bool {
		return func(o option) bool {
			return slices.ContainsFunc(lists, func(l []string) bool { return slices.Contains(l, o.name) })
		}
	}
	allNamed := func(list []string) bool {
		return !slices.ContainsFunc(p.opts, func(o option) bool { return !slices.Contains(list, o.name) })
	}
	listed := func(words, list []string) bool {
		return slices.ContainsFunc(words, func(s string) bool { return slices.Contains(list, s) })
	}
	prefixed := func(list []string) func(string) bool {
		return func(s string) bool {
			return slices.ContainsFunc(list, func(pre string) bool { return strings.HasPrefix(s, pre) })
		}
	}
	switch {
	case w.NoArgs && len(p.rest) > 0,
		w.OnlyOptions != nil && (!allNamed(w.OnlyOptions) || slices.ContainsFunc(p.args, func(s string) bool { return !slices.Contains(w.OnlyOptions, s) })),
		w.OnlyWords != nil && (!allNamed(w.OnlyWords) || !slices.Contains(w.OnlyWords, word0(p.args))),
		w.NoOption != nil && has(w.NoOption),
		w.NoWord != nil && listed(p.rest, w.NoWord),
		w.AllOptionsIn != nil && (len(p.args) > 0 || !allNamed(w.AllOptionsIn)),
		w.RequireOptionOrSub != nil && !listed(p.sub[:min(1, len(p.sub))], slices.Concat(w.RequireOptionOrSub, c.frozen)) &&
			!slices.ContainsFunc(p.opts, named(w.RequireOptionOrSub, c.frozen)):
		return false
	}
	present, hit := 0, false
	alt := func(given bool, holds func() bool) {
		if given {
			present++
			hit = hit || holds()
		}
	}
	matches := func(i int, words []string) func() bool {
		return func() bool { return slices.ContainsFunc(words, e.res[i].MatchString) }
	}
	letters := strings.Join(w.AnyOptionClusterHas, "")
	alt(w.AnyOption != nil, func() bool { return has(w.AnyOption) })
	alt(w.AnyOptionPrefix != nil, func() bool {
		return slices.ContainsFunc(p.opts, func(o option) bool { return prefixed(w.AnyOptionPrefix)(o.word) })
	})
	alt(w.AnyOptionClusterHas != nil, func() bool {
		return slices.ContainsFunc(p.opts, func(o option) bool {
			return o.word[0] == '-' && o.word[1] != '-' && strings.ContainsAny(o.word, letters)
		}) || len(p.rest) > 0 && !c.isOption(p.rest[0]) && strings.ContainsAny(p.rest[0], letters)
	})
	alt(w.AnyWord != nil, func() bool { return listed(p.rest, w.AnyWord) })
	alt(w.AnyWordPrefix != nil, func() bool { return slices.ContainsFunc(p.args, prefixed(w.AnyWordPrefix)) })
	alt(w.OptionValue != nil, func() bool {
		return slices.ContainsFunc(p.opts, func(o option) bool {
			pattern, ok := w.OptionValue[o.name]
			return ok && o.hasValue && c.matchAlts(pattern, []string{o.value}) == 1
		})
	})
	alt(w.OrURIParam != nil, func() bool { return uriParamHolds(word0(p.args), w.OrURIParam) })
	scripts := slices.Clone(p.args)
	for _, o := range p.opts {
		if o.hasValue && isScriptOption(o.name) {
			scripts = append(scripts, o.value)
		}
	}
	alt(w.ScriptMatches != "", matches(0, scripts))
	alt(w.SQLMatches != "", matches(1, p.args))
	alt(w.AnyArgMatches != "", matches(2, p.args))
	alt(w.AnyWordMatches != "", matches(3, p.rest))
	alt(w.ScriptHasWrite, matches(4, scripts))
	alt(w.LastSubWord != "", func() bool {
		return len(p.run) > 0 && c.matchAlts(w.LastSubWord, p.run[len(p.run)-1:]) == 1
	})
	alt(w.AnySubWord != "", func() bool {
		return slices.ContainsFunc(p.run, func(s string) bool { return c.matchAlts(w.AnySubWord, []string{s}) == 1 })
	})
	return present == 0 || hit
}

// uriParamHolds reports whether the database operand db is a "file:" URI
// whose query has one of the listed key=value parameters and no other value
// for that key. A query with a percent escape is refused, since SQLite
// decodes it and the text compared here would not be the parameter read;
// the query ends at "#".
func uriParamHolds(db string, list []string) bool {
	uri, isURI := strings.CutPrefix(db, "file:")
	_, query, _ := strings.Cut(uri, "?")
	query, _, _ = strings.Cut(query, "#")
	if !isURI || strings.Contains(query, "%") {
		return false
	}
	params := strings.Split(query, "&")
	return slices.ContainsFunc(list, func(want string) bool {
		key, _, _ := strings.Cut(want, "=")
		return slices.Contains(params, want) && !slices.ContainsFunc(params, func(s string) bool {
			return strings.HasPrefix(s, key+"=") && s != want
		})
	})
}
