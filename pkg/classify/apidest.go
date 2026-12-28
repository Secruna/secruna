// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// NetMatch is the table's verdict for one segment with its hosts (§7.2) and
// the raise rules 1 and 2 of guard-classification §6.6 applied: the API
// destinations of §7.3 and the detectors gh_api, az_devops_invoke and
// http_client of §6.7. The other raise rules are not applied.
type NetMatch struct {
	EntryMatch
	// Hosts are the destinations in the order of the words, each once. A
	// segment with the tag network and no visible host has HostUnknown.
	Hosts []HostRef
	// Destination names what raised or set the class: the id of an
	// api_destinations row, or "detector:<name>"; empty otherwise.
	Destination string
}

// NetworkCommand unwraps command and returns one verdict per effective
// segment in source order, as MatchCommand does, with hosts and API
// destinations. git describes the repository of the working directory. An
// error means the command was not assessed: the result is nil.
func (t *Table) NetworkCommand(command string, git GitInfo) ([]NetMatch, error) {
	effs, err := Unwrap(command)
	if err != nil {
		return nil, err
	}
	var out []NetMatch
	exprs := exprCache{}
	var walk func(es []Effective)
	walk = func(es []Effective) {
		for i := range es {
			out = append(out, t.matchNetwork(&es[i], git, exprs))
			walk(es[i].Inner)
		}
	}
	walk(effs)
	return out, nil
}

// matchNetwork is the verdict for one effective segment.
func (t *Table) matchNetwork(e *Effective, git GitInfo, exprs exprCache) NetMatch {
	m := NetMatch{EntryMatch: t.MatchEntry(e.Program, e.Args)}
	row, entry, p := t.entryOf(m.Rule, e.Program, e.Args)
	if class, dns := t.dnsClass(e.Program); m.Rule == "" && dns {
		m.Rule, m.Class, m.Tags = ruleDNS, class, []string{TagNetwork}
		entry = &entryRow{Hosts: t.DNSPrograms["hosts"]}
		// There is no DNS option schema here. Keep option words so an
		// option's value cannot be mistaken for the destination. An option
		// before the host conservatively yields unknown via firstHostArg;
		// pingHost knows the options of ping.
		p.args = e.Args
	}
	var urls []urlArg
	detector := ""
	if entry != nil {
		m.Hosts = envHosts(segmentHosts(entry, &p, e.Args, e.Program, m.Cwd, git), e)
		if entry.Hosts != nil { // §7.3: a URL argument of any program with a hosts rule (D4)
			urls = urlWords(e.Args)
		}
		detector = entry.Detector
		if row != nil {
			detector = cmpOr(detector, row.Detector, row.base.Detector)
		}
	}
	write := t.attachedWriteMarker(e.Args)
	destWrite := write
	if e.Inline != nil && slices.Contains(e.Inline.Tags, TagNetwork) { // §6.5: the hosts of URL literals
		m.Tags = withNetwork(m.Tags)
		// §7.3 on the URL literals of the code: a method name in the code
		// (requests.post, method: "PUT") is its write marker.
		if re, err := inlineURL(); err != nil {
			m.Hosts = append(m.Hosts, HostRef{Host: HostUnknown}) // fail closed: the literals are not read
		} else {
			for _, w := range re.FindAllString(e.Inline.Code, -1) {
				if u, ok := parseURL(w, SourceURL); ok {
					urls = append(urls, u)
				}
			}
		}
		destWrite = destWrite || slices.ContainsFunc(strings.FieldsFunc(e.Inline.Code, notAlnum), t.isMethod)
		for _, h := range e.Inline.Hosts {
			ref := HostRef{Host: HostUnknown}
			if host, ok := NormaliseHost(h); ok {
				ref = HostRef{Host: host, Source: SourceURL}
			}
			if !slices.Contains(m.Hosts, ref) {
				m.Hosts = append(m.Hosts, ref)
			}
		}
	}
	applyDetector(detector, &m, &p, e.Args, write, t.methods(e.Args))
	if id := t.destination(urls, e.Args, destWrite, exprs); id != "" {
		m.Class, m.Destination = ClassOutbound, id
	} else if id := t.wordDestination(e.Program, e.Args, slices.Contains(m.Tags, TagNetwork), write); id != "" {
		m.Class, m.Destination, m.Tags = ClassOutbound, id, withNetwork(m.Tags)
	}
	if slices.Contains(m.Tags, TagNetwork) && len(m.Hosts) == 0 {
		m.Hosts = []HostRef{{Host: HostUnknown}} // PR-21
	}
	return m
}

// inlineURL finds the URL literals of inline code: a url_args scheme and
// the characters up to a quote, a space or a bracket. It is compiled on
// first use, not at package initialisation (guard-runtime §2.1 rule 3).
//
//nolint:gochecknoglobals // immutable compiled expression, built once on first use
var inlineURL = sync.OnceValues(func() (*regexp.Regexp, error) {
	return regexp.Compile(`(?i)\b(https?|wss?|ftp)://[^\s"'\x60<>()\[\]{}\\,;]+`)
})

// notAlnum reports whether r is neither an ASCII letter nor a digit.
func notAlnum(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
}

// ruleDNS is the Rule of a segment that the dns_programs row decided.
const ruleDNS = "dns_programs"

// dnsClass returns the class of the dns_programs row and whether program is
// one of its programs (dig, nslookup, …).
func (t *Table) dnsClass(program string) (Class, bool) {
	dns, _ := t.DNSPrograms["programs"].([]any)
	class, _ := t.DNSPrograms["class"].(string)
	return Class(class), slices.Contains(dns, any(program))
}

// withNetwork adds the tag network when it is absent.
func withNetwork(tags []string) []string {
	if slices.Contains(tags, TagNetwork) {
		return tags
	}
	return append(tags, TagNetwork)
}

// entryOf finds the entry that MatchEntry selected and parses the words for
// it. entry is nil when rule is not the id of an entry of the program.
func (t *Table) entryOf(rule, program string, args []string) (row *progRow, entry *entryRow, p parsed) {
	row = t.byName[program]
	for i := 0; row == nil && i < len(t.patterns); i++ {
		if strings.HasPrefix(program, strings.TrimSuffix(t.patterns[i].Program, "*")) {
			row = t.patterns[i]
		}
	}
	if row == nil {
		return nil, nil, p
	}
	c := cmdline{slash: program == "cmd" || program == "cmd.exe", base: row.base, frozen: row.FrozenOptions}
	n, _ := c.globals(args)
	for _, list := range [2][]*entryRow{row.ExtraEntries, row.base.Entries} {
		for _, e := range list {
			if e.ID == rule {
				k, used, _ := c.matchEntrySub(e, args[n:]) // the words MatchEntry matched
				return row, e, c.parse(e, args[n:], k, used)
			}
		}
	}
	return row, nil, p
}

// isMethod reports whether s is one of write_markers.words, in any case.
func (t *Table) isMethod(s string) bool {
	return slices.ContainsFunc(t.WriteMarkers.Words, func(w string) bool { return strings.EqualFold(w, s) })
}

// methods returns the values of the method options of write_markers in
// args, upper-cased, in order: "-X v", "--method v", "--method=v", and in a
// short-option cluster "-Xv", "-sXv" and "-sX v".
func (t *Table) methods(args []string) (out []string) {
	opts := t.WriteMarkers.MethodOptions
	for i, a := range args {
		name, value, eq := strings.Cut(a, "=")
		switch {
		case slices.Contains(opts, a) && i+1 < len(args):
			out = append(out, strings.ToUpper(args[i+1]))
		case eq && slices.Contains(opts, name):
			out = append(out, strings.ToUpper(value))
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			for j := 1; j < len(a); j++ {
				if !slices.Contains(opts, "-"+a[j:j+1]) {
					continue
				}
				if v := a[j+1:]; v != "" {
					out = append(out, strings.ToUpper(v))
				} else if i+1 < len(args) {
					out = append(out, strings.ToUpper(args[i+1]))
				}
				break
			}
		}
	}
	return out
}

// attachedWriteMarker reports whether the words carry a write marker (§6.6
// rule 2, table member write_markers). It differs from writeMarker of
// precedence.go, which reads neither a value attached to a short option
// (-d@file) nor a short-option cluster (-sd). A word is a marker when it is
// one of words in any case (POST), one of options (-d, --data), a long
// option of options with "=value", a method option whose value is one of
// words (-XPOST, -sX POST, --request=PUT), begins with one of
// argument_prefixes (data=), or is a short-option cluster with a letter of
// options (clusterMarker).
func (t *Table) attachedWriteMarker(args []string) bool {
	return t.markedWith(args, t.methods(args))
}

// markedWith is attachedWriteMarker with methods, the result of
// t.methods(args), computed by the caller.
func (t *Table) markedWith(args, methods []string) bool {
	wm := &t.WriteMarkers
	if slices.ContainsFunc(methods, t.isMethod) {
		return true
	}
	more := moreBodyOptions()
	for _, a := range args { // a property of each word: the caller may leave out repeats
		name, _, eq := strings.Cut(a, "=")
		switch {
		case t.isMethod(a), slices.Contains(wm.Options, a), slices.Contains(more, name),
			eq && strings.HasPrefix(name, "--") && slices.Contains(wm.Options, name),
			slices.ContainsFunc(wm.ArgumentPrefixes, func(pre string) bool { return strings.HasPrefix(a, pre) }),
			clusterMarker(a, wm.Options):
			return true
		}
	}
	return false
}

// moreBodyOptions are options of curl and wget that send a body and that
// write_markers.options of the table does not name.
func moreBodyOptions() []string {
	return []string{"--data-ascii", "--form-string", "--post-data", "--post-file"}
}

// bodyValues returns the values of the options opts in args, in order: the
// next word, the text after "=", or the rest of a short-option cluster
// (-sd@f). A missing value, and that of an option which always names a file,
// is "@": a body that the words do not show.
func bodyValues(args, opts []string) (values []string) {
	for i, a := range args {
		name, v, attached := strings.Cut(a, "=")
		if len(a) > 2 && a[0] == '-' && a[1] != '-' {
			at := clusterOption(a, opts)
			if at == 0 || strings.ContainsAny(a[:at], "XH") { // -XPOST, -Hname: the rest is a method or a header
				continue
			}
			name, v = "-"+a[at:at+1], a[at+1:]
			attached = v != ""
		}
		if !slices.Contains(opts, name) {
			continue
		}
		switch {
		case slices.Contains([]string{"-T", "--upload-file", "--input", "--post-file"}, name), !attached && i+1 == len(args):
			v = "@"
		case !attached:
			v = args[i+1]
		}
		values = append(values, v)
	}
	return values
}

// bodyHidden reports whether the body of an HTTP request may hold text that
// the words do not show: a value with an expansion or from a file (@f,
// name@f, name=@f, name=<f), or an operand of http and xh (@f, name=@f,
// name=$V).
func (t *Table) bodyHidden(args []string) bool {
	hidden := func(v string) bool {
		_, field, _ := strings.Cut(v, "=")
		return strings.HasPrefix(v, "@") || strings.IndexAny(field, "@<$`") == 0
	}
	if slices.ContainsFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") && hidden(a) }) {
		return true
	}
	opts := slices.Concat(t.WriteMarkers.Options, moreBodyOptions())
	return slices.ContainsFunc(bodyValues(args, opts), func(v string) bool {
		name, _, at := strings.Cut(v, "@")
		return hidden(v) || strings.ContainsAny(v, "$`") || at && !strings.ContainsAny(name, "{\"'= ") // --data-urlencode name@f
	})
}

// clusterMarker reports whether a word of short options ("-sd", "-sSd",
// "-d@f", "-fsSd@f") has a letter that is one of opts (clusterOption).
func clusterMarker(a string, opts []string) bool {
	return clusterOption(a, opts) > 0
}

// clusterOption returns the index in a, a word of short options, of the
// letter that is one of opts and takes the rest of the word, or the next
// word when it is the last letter, as its value; 0 without one. One
// exception keeps curl's flag cluster -fsSL a flag cluster: after "f"
// (curl --fail, gh api --raw-field) a rest of letters only is more flags.
func clusterOption(a string, opts []string) int {
	if len(a) < 3 || a[0] != '-' || a[1] == '-' {
		return 0
	}
	notLetter := func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') }
	for j := 1; j < len(a); j++ {
		if !slices.Contains(opts, "-"+a[j:j+1]) {
			continue
		}
		if rest := a[j+1:]; a[j] != 'f' || rest == "" || strings.ContainsFunc(rest, notLetter) {
			return j
		}
	}
	return 0
}

// destination returns the id of the first api_destinations row that a URL
// argument matches (§7.3): the host is the row's exact name or glob ("*"
// alone is any host, an unknown one included), the URL path matches path,
// and for a row with body_matches a word of the segment matches it or the
// body is not visible (bodyHidden). The expression is tried on every word,
// not on the body alone, which can only raise the class. A row
// with needs_write applies only when write is set. Fail closed: an unknown
// host (an expansion, a name idnaMap does not hold) may be the row's host,
// so it matches a row whose path is not empty on that path alone; and an
// expression that does not compile matches.
func (t *Table) destination(urls []urlArg, args []string, write bool, exprs exprCache) string {
	for _, row := range t.APIDestinations {
		host, _ := row["host"].(string)
		if needs, _ := row["needs_write"].(bool); host == "" || needs && !write {
			continue
		}
		expr, _ := row["path"].(string)
		for _, u := range urls {
			hostOK := hostGlob(host, u.ref.Host) || u.ref.Host == HostUnknown && expr != ""
			if hostOK && exprs.matchesAny(expr, []string{u.path}) &&
				(exprs.matchesAny(row["body_matches"], args) || t.bodyHidden(args)) {
				id, _ := row["id"].(string)
				return id
			}
		}
	}
	return ""
}

// wordDestination returns the id of the first word row whose word occurs in
// a word of the segment. A row with programs_only applies to those
// programs; a row without it to every segment with the tag network.
func (t *Table) wordDestination(program string, args []string, network, write bool) string {
	for _, row := range t.APIDestinations {
		word, _ := row["word"].(string)
		only, restricted := row["programs_only"].([]any)
		needs, _ := row["needs_write"].(bool)
		if word == "" || needs && !write || restricted && !slices.Contains(only, any(program)) || !restricted && !network {
			continue
		}
		if slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, word) }) {
			id, _ := row["id"].(string)
			return id
		}
	}
	return ""
}

// hostGlob matches a normalised host against a row's host.
func hostGlob(pattern, host string) bool {
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, host)
	return ok && err == nil && host != HostUnknown
}

// exprCache holds the expressions of api_destinations that one command
// needed, so that its segments compile each once; nil for an expression that
// does not compile. It lives for one NetworkCommand call.
type exprCache map[string]*regexp.Regexp

// matchesAny reports whether the RE2 expression expr matches one of texts.
// No expression matches everything, and so does one that does not compile.
func (c exprCache) matchesAny(expr any, texts []string) bool {
	s, _ := expr.(string)
	if s == "" {
		return true
	}
	re, seen := c[s]
	if !seen {
		re, _ = regexp.Compile(s) // nil when it does not compile
		c[s] = re
	}
	return re == nil || slices.ContainsFunc(texts, re.MatchString)
}
