// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const (
	dayLayout = "2006-01-02"
	tsLayout  = "2006-01-02T15:04:05.000Z"
	maxLine   = 16 << 10 // a stored record is bounded at 16 KiB (guard-runtime §8.6)
	topN      = 20
)

// MaxFile bounds the bytes that one Load reads from a daily file; a larger file is an error, not a
// partial result. Walk keeps no record in memory and has no bound.
const MaxFile = 256 << 20

// MaxTotal bounds the bytes that one Load keeps in memory over all the daily files it reads.
const MaxTotal = 1 << 30

// ExceptionDays is how many days before the period guard report reads, so that it sees an
// exception added before the period that expires in it (an exception lasts at most 30 days).
const ExceptionDays = 31

// Display returns s in the display form of redaction point R7 (guard-runtime §7), with every
// control, format (bidirectional, zero-width) and separator character replaced, so that a value
// from tool input never reaches a terminal raw or looks different from what ran.
func Display(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '�'
		}
		return r
	}, secrets.Redact(s))
}

// DayFiles returns the names of the daily files of $SECRUNA_HOME/events in date order.
func DayFiles(home string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(home, "events"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("report: list the daily files: %w", err)
	}
	var out []string
	for _, e := range entries { // ReadDir sorts by name: date order
		day, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if _, err := time.Parse(dayLayout, day); ok && err == nil && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Scanned is what Scan read: the lines it could not read, the position after the last complete line
// and the size, which is larger when the last line is torn.
type Scanned struct {
	Unreadable int
	End, Size  int64
}

// Scan passes each record of r to each, one line at a time. A complete line that is over the record
// bound, or is not a record with a time, counts as unreadable.
func Scan(r io.Reader, each func(schema.Event)) (Scanned, error) {
	var s Scanned
	br := bufio.NewReaderSize(r, maxLine)
	for {
		part, err := br.ReadSlice('\n')
		s.Size += int64(len(part))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // the rest of the line follows
		}
		if errors.Is(err, io.EOF) {
			return s, nil
		}
		if err != nil {
			return s, err
		}
		var e schema.Event
		whole := s.Size-s.End == int64(len(part))
		if whole && json.Unmarshal(part, &e) == nil && validTime(e.TS) {
			each(e)
		} else {
			s.Unreadable++
		}
		s.End = s.Size
	}
}

func validTime(ts string) bool {
	_, err := time.Parse(time.RFC3339Nano, ts)
	return err == nil
}

// withTorn is the number of unreadable lines with a torn last line counted as one.
func (s Scanned) withTorn() int {
	if s.Size > s.End {
		return s.Unreadable + 1
	}
	return s.Unreadable
}

// ParseLines is Scan of b in memory; a torn last line counts as unreadable.
func ParseLines(b []byte) (events []schema.Event, unreadable int) {
	s, _ := Scan(bytes.NewReader(b), func(e schema.Event) { events = append(events, e) }) // reading from memory does not fail
	return events, s.withTorn()
}

// Cursor is where a read of the log ended: the newest daily file read and the position after its
// last complete line, where guard log --follow continues, and the number of unreadable lines.
type Cursor struct {
	Unreadable int
	File       string
	Offset     int64
}

// Walk passes the records of the daily files dated on or after since to each, one at a time and
// without the lock; the caller selects by ts. It has no end date: a record whose time is before the
// day of the newest file (two hooks at midnight, a clock set back) is kept in that file. An absent
// log has no records.
func Walk(ctx context.Context, home string, since time.Time, each func(schema.Event)) (Cursor, error) {
	return walk(ctx, home, since, math.MaxInt64, math.MaxInt64, each)
}

// walk is Walk that refuses a daily file over perFile bytes, and files over total bytes together.
func walk(ctx context.Context, home string, since time.Time, perFile, total int64, each func(schema.Event)) (Cursor, error) {
	files, err := DayFiles(home)
	if err != nil {
		return Cursor{}, err
	}
	var out Cursor
	for _, f := range files {
		if !since.IsZero() && f < since.UTC().Format(dayLayout) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Cursor{}, fmt.Errorf("report: %w", err)
		}
		s, err := scanFile(filepath.Join(home, "events", f), min(perFile, total), each)
		if err != nil {
			return Cursor{}, fmt.Errorf("report: read %s: %w", f, err)
		}
		total -= s.Size
		out = Cursor{Unreadable: out.Unreadable + s.withTorn(), File: f, Offset: s.End}
	}
	return out, nil
}

// scanFile scans the file at path up to the size it has when opened, or refuses one over limit bytes.
func scanFile(path string, limit int64, each func(schema.Event)) (Scanned, error) {
	fh, err := os.Open(path) //nolint:gosec // G304: a daily file of the log.
	if err != nil {
		return Scanned{}, err
	}
	defer func() { _ = fh.Close() }()
	fi, err := fh.Stat()
	if err != nil {
		return Scanned{}, err
	}
	if fi.Size() > limit {
		return Scanned{}, errors.New("larger than the limit")
	}
	return Scan(io.LimitReader(fh, fi.Size()), each)
}

// Loaded is the records of a period in memory, and where the read ended.
type Loaded struct {
	Events []schema.Event
	Cursor
}

// Load returns the records of Walk that are before until (all of them with a zero until) and the
// number of unreadable lines. A daily file over MaxFile, or files over MaxTotal, are an error.
func Load(ctx context.Context, home string, since, until time.Time) ([]schema.Event, int, error) {
	l, err := load(ctx, home, since, until, MaxTotal)
	return l.Events, l.Unreadable, err
}

func load(ctx context.Context, home string, since, until time.Time, limit int64) (Loaded, error) {
	var out Loaded
	cur, err := walk(ctx, home, since, MaxFile, limit, func(e schema.Event) {
		if ts, err := time.Parse(time.RFC3339Nano, e.TS); until.IsZero() || err != nil || ts.Before(until) {
			out.Events = append(out.Events, e)
		}
	})
	if err != nil {
		return Loaded{}, err
	}
	out.Cursor = cur
	return out, nil
}

// Options select the period of a report and describe the current effective policy.
type Options struct {
	Since, Until time.Time
	// Rules are the rule ids of the current effective policy; nil means it could not be read, and
	// rules that never fired are then not assessed.
	Rules []string
	// Policy labels the policy in the heading and PolicyHash is its hash. The short hash of the last
	// decision's policy is shown instead when Policy is empty or that decision has another hash; an
	// empty PolicyHash is not compared.
	Policy, PolicyHash string
}

// Count is a number of decisions under a key.
type Count struct {
	Key string `json:"key"`
	N   int    `json:"count"`
}

// Day is the number of Ask decisions of one UTC day with at least one decision.
type Day struct {
	Day  string `json:"day"`
	Asks int    `json:"asks"`
}

// Group is a normalised action with its rule and how often it was decided. In the top lists the
// group is the action alone and Rule is its most frequent rule.
type Group struct {
	Action string `json:"action"`
	Rule   string `json:"rule"`
	N      int    `json:"count"`
	// readLocal is true while every instance is a shell command classified read or local.
	readLocal bool
}

// Report is the result of secruna guard report (guard-runtime §13.3).
type Report struct {
	Since      string `json:"since"`
	Until      string `json:"until"`
	Policy     string `json:"policy"`
	Mode       string `json:"mode"`
	Clients    int    `json:"clients"`
	Unreadable int    `json:"unreadable_lines"`
	Total      int    `json:"decisions"`
	// Decisions counts a record with a stricter observed decision under both: as "ask" and as
	// "would block", for example. The counts can therefore add up to more than Total.
	Decisions          []Count          `json:"by_decision"`
	Days               []Day            `json:"asks_per_day"`
	MedianAsks         float64          `json:"median_asks_per_day"`
	MaxAsks            int              `json:"max_asks_per_day"`
	MaxDay             string           `json:"max_day,omitempty"`
	Rules              []Count          `json:"by_rule"`
	TopAsk             []Group          `json:"top_ask"`
	TopBlocked         []Group          `json:"top_blocked"`
	NeverFiredAssessed bool             `json:"never_fired_assessed"`
	NeverFired         []string         `json:"never_fired"`
	ExpiredExceptions  int              `json:"expired_exceptions"`
	Pauses             int              `json:"pauses"`
	TamperFindings     int              `json:"tamper_findings"`
	FailOpen           int              `json:"fail_open"`
	Recommendations    []Recommendation `json:"recommendations"`
}

// facts are what the recommendation rules read besides the Report.
type facts struct {
	asks                     []Group
	unlisted                 map[string]int
	readLocal, blockedRL     int
	periodDays               float64
	coversFirstDay, observed bool
}

// Build computes the report of the records of the period; unreadable is the number of lines that
// could not be read. A record whose time does not parse counts as unreadable. Exception records
// before the period are read too, for the exceptions that expire in it.
func Build(events []schema.Event, unreadable int, o Options) Report {
	return build(slices.Values(events), func() int { return unreadable }, o)
}

// FromLog is Build of the local log of home, read one record at a time, so that its size does not matter.
func FromLog(ctx context.Context, home string, o Options) (Report, error) {
	var cur Cursor
	var err error
	records := func(yield func(schema.Event) bool) {
		cur, err = Walk(ctx, home, o.Since.AddDate(0, 0, -ExceptionDays), func(e schema.Event) { yield(e) }) // build never stops early
	}
	r := build(records, func() int { return cur.Unreadable }, o)
	if err != nil {
		return Report{}, err
	}
	return r, nil
}

// build is Build of a sequence, which it reads to the end before it calls unreadable.
func build(events iter.Seq[schema.Event], unreadable func() int, o Options) Report {
	r := Report{Since: o.Since.UTC().Format(dayLayout), Until: o.Until.UTC().Format(dayLayout), Policy: o.Policy}
	f := facts{unlisted: map[string]int{}, periodDays: o.Until.Sub(o.Since).Hours() / 24}
	counts, rules, clients, fired, days := map[string]int{}, map[string]int{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	asks, blocked := map[[2]string]*Group{}, map[[2]string]*Group{}
	modes, ends := map[string]bool{}, map[string]time.Time{}
	var lastPolicy string
	tally := func(e schema.Event, day string, enforced, readLocal bool) { // one decision, made or observed
		key := e.Decision
		if !enforced && e.Decision != "auto" {
			key = "would " + e.Decision
		}
		counts[key]++
		fired[e.RuleID] = true
		switch e.Decision {
		case "ask":
			days[day]++
			addGroup(asks, e, readLocal)
			if e.MCP != nil && (e.DefaultUsed == "mcp.unlisted" || e.RuleID == "mcp.unlisted") {
				f.unlisted[e.MCP.Server]++
			}
		case "blocked":
			addGroup(blocked, e, readLocal)
			if readLocal {
				f.blockedRL++
			}
		}
	}
	for e := range events {
		ts, err := time.Parse(time.RFC3339Nano, e.TS)
		if err != nil {
			r.Unreadable++
			continue
		}
		if !ts.Before(o.Until) {
			continue
		}
		if strings.HasPrefix(e.Type, "guard.exception.") {
			r.Unreadable += exception(ends, e, ts)
			continue
		}
		if ts.Before(o.Since) {
			continue
		}
		f.coversFirstDay = f.coversFirstDay || ts.Before(o.Since.Add(24*time.Hour))
		switch e.Type {
		case "guard.paused":
			r.Pauses++
		case "guard.tamper.detected":
			if e.Tamper != nil {
				r.TamperFindings += len(e.Tamper.Findings)
			}
		case "guard.decision":
			enforced := e.Enforced != nil && *e.Enforced
			r.Total++
			lastPolicy, clients[e.Client], modes[e.Mode] = e.PolicyHash, true, true
			rules[e.RuleID]++
			for _, m := range e.MatchedRules {
				fired[m.RuleID] = true
			}
			day := ts.UTC().Format(dayLayout)
			days[day] += 0 // a day with a decision counts, even with no Ask
			readLocal := e.Shell != nil && (e.Shell.Class == "read" || e.Shell.Class == "local")
			if readLocal {
				f.readLocal++
			}
			if e.Resolution == "internal_error" && !enforced {
				r.FailOpen++
			}
			tally(e, day, enforced, readLocal)
			if stricterWould(e) {
				e.Decision, e.RuleID, e.DefaultUsed = e.Would.Decision, e.Would.RuleID, ""
				tally(e, day, false, readLocal)
			}
		}
	}
	r.Unreadable += unreadable()
	r.Clients = len(clients)
	for _, end := range ends {
		if end.After(o.Since) && !end.After(o.Until) {
			r.ExpiredExceptions++
		}
	}
	for m := range modes { // one mode for the whole period, or "mixed"
		r.Mode = cmp.Or(r.Mode, m)
		if len(modes) > 1 {
			r.Mode = "mixed"
		}
	}
	f.observed = r.Mode == "observe"
	if r.Policy == "" || (o.PolicyHash != "" && o.PolicyHash != lastPolicy) {
		r.Policy = shortHash(lastPolicy)
	}
	for _, k := range []string{"auto", "ask", "would ask", "blocked", "would blocked"} {
		if counts[k] > 0 || k == "auto" {
			r.Decisions = append(r.Decisions, Count{strings.Replace(k, "would blocked", "would block", 1), counts[k]})
		}
	}
	r.Rules = sortedCounts(rules)
	r.Days, r.MedianAsks, r.MaxAsks, r.MaxDay = perDay(days)
	f.asks = top(asks, len(asks))
	r.TopAsk, r.TopBlocked = top(byAction(asks), topN), top(byAction(blocked), topN)
	if o.Rules != nil {
		r.NeverFiredAssessed, r.NeverFired = true, []string{}
		for _, id := range slices.Sorted(slices.Values(o.Rules)) {
			if !fired[id] {
				r.NeverFired = append(r.NeverFired, id)
			}
		}
	}
	r.Recommendations = recommend(r, f)
	return r
}

// stricterWould reports whether observed rules would have decided e more strictly than it was. The
// record of an internal error in observe mode repeats its own decision there and is not counted twice.
func stricterWould(e schema.Event) bool {
	return e.Would != nil && (e.Would.Decision == "blocked" && e.Decision != "blocked" || e.Would.Decision == "ask" && e.Decision == "auto")
}

func addGroup(groups map[[2]string]*Group, e schema.Event, readLocal bool) {
	action := normalise(e)
	if action == "" {
		return // a minimal record contributes counts only
	}
	k := [2]string{action, e.RuleID}
	if groups[k] == nil {
		groups[k] = &Group{Action: action, Rule: e.RuleID, readLocal: true}
	}
	groups[k].N++
	groups[k].readLocal = groups[k].readLocal && readLocal
}

// byAction merges the groups of one normalised summary over their rules (§13.3 item 4); the merged
// group names its most frequent rule, the first in id order on a tie.
func byAction(groups map[[2]string]*Group) map[[2]string]*Group {
	out := map[[2]string]*Group{}
	for _, g := range top(groups, len(groups)) { // most frequent rule of each action first
		k := [2]string{g.Action}
		if out[k] == nil {
			out[k] = &Group{Action: g.Action, Rule: g.Rule}
		}
		out[k].N += g.N
	}
	return out
}

// exception records the end of an added exception in ends (the day after its last day, UTC) and
// drops one removed before that end; it returns 1 for a record whose expires cannot be read.
func exception(ends map[string]time.Time, e schema.Event, ts time.Time) int {
	if e.Lifecycle == nil {
		return 1
	}
	id := e.Lifecycle.ExceptionID
	if e.Type == "guard.exception.removed" {
		if end, ok := ends[id]; ok && ts.Before(end) {
			delete(ends, id)
		}
		return 0
	}
	last, err := time.Parse(dayLayout, e.Lifecycle.Expires)
	if e.Type != "guard.exception.added" || err != nil {
		return 1
	}
	ends[id] = last.AddDate(0, 0, 1)
	return 0
}

// normalise returns the normalised summary of §13.3 item 4, in the display form.
func normalise(e schema.Event) string {
	switch {
	case e.MCP != nil && e.MCP.Server != "":
		return Display("mcp " + e.MCP.Server + "." + e.MCP.Tool)
	case e.Shell != nil && e.Shell.Program != "":
		words := []string{e.Shell.Program}
		if e.Shell.Subcommand != "" {
			words = append(words, e.Shell.Subcommand)
		}
		if len(strings.Fields(e.Summary)) > len(words) {
			words = append(words, "<…>")
		}
		return Display(strings.Join(words, " "))
	case (e.Kind == "file_read" || e.Kind == "file_write") && len(e.Paths) > 0:
		p, verb := e.Paths[0], strings.TrimPrefix(e.Kind, "file_")
		prefix := ""
		for _, root := range []string{"~/", "/"} {
			if rest, ok := strings.CutPrefix(p, root); ok {
				prefix, p = root, rest
				break
			}
		}
		first, _, _ := strings.Cut(p, "/")
		return Display(verb + " " + prefix + first)
	}
	return Display(e.Summary)
}

func sortedCounts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for k, n := range m {
		out = append(out, Count{k, n})
	}
	slices.SortFunc(out, func(a, b Count) int { return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Key, b.Key)) })
	return out
}

func top(groups map[[2]string]*Group, n int) []Group {
	out := make([]Group, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int {
		return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Action, b.Action), cmp.Compare(a.Rule, b.Rule))
	})
	return out[:min(n, len(out))]
}

// perDay returns the Ask count of each day with a decision, their median and their maximum (NFR-3.9).
func perDay(days map[string]int) ([]Day, float64, int, string) {
	out := make([]Day, 0, len(days))
	for _, d := range slices.Sorted(maps.Keys(days)) {
		out = append(out, Day{d, days[d]})
	}
	if len(out) == 0 {
		return out, 0, 0, ""
	}
	counts := make([]int, len(out))
	maxDay := out[0]
	for i, d := range out {
		counts[i] = d.Asks
		if d.Asks > maxDay.Asks {
			maxDay = d
		}
	}
	slices.Sort(counts)
	n := len(counts)
	return out, float64(counts[(n-1)/2]+counts[n/2]) / 2, maxDay.Asks, maxDay.Day
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	return h[:min(len(h), 12)]
}

// Render returns the report as table, md or json.
func (r Report) Render(format string) ([]byte, error) {
	switch format {
	case "table":
		return []byte(r.table()), nil
	case "md":
		return []byte(r.markdown()), nil
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		return append(b, '\n'), err
	}
	return nil, errors.New("report: unknown format")
}

// label is "would-ask" style in observe mode and "ask" style otherwise.
func (r Report) label(decision string) string {
	if r.Mode == "observe" {
		return "would-" + decision
	}
	return decision
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func percent(n, total int) string {
	return strconv.FormatFloat(float64(n)*100/float64(max(total, 1)), 'f', 1, 64) + "%"
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// sections are the label and value of the lines after the top lists, in both text formats.
func (r Report) sections() [][2]string {
	never := "not assessed (the current policy could not be read)"
	if r.NeverFiredAssessed {
		never = cmp.Or(strings.Join(r.NeverFired, ", "), "none")
	}
	var byRule []string
	for _, c := range r.Rules {
		byRule = append(byRule, fmt.Sprintf("%s %d", Display(c.Key), c.N))
	}
	return [][2]string{
		{"By rule", cmp.Or(strings.Join(byRule, " · "), "none")},
		{"Never fired", Display(never)},
		{"Exceptions", fmt.Sprintf("%d expired", r.ExpiredExceptions)},
		{"Pauses", strconv.Itoa(r.Pauses)},
		{"Tamper", fmt.Sprintf("%d findings", r.TamperFindings)},
		{"Fail-open", strconv.Itoa(r.FailOpen)},
		{"Unreadable", fmt.Sprintf("%d lines", r.Unreadable)},
	}
}

func (r Report) decisionsLine() string {
	parts := []string{thousands(r.Total) + " total"}
	for _, c := range r.Decisions {
		parts = append(parts, fmt.Sprintf("%s %s (%s)", c.Key, thousands(c.N), percent(c.N, r.Total)))
	}
	return strings.Join(parts, " · ")
}

func (r Report) perDayLine() string {
	s := fmt.Sprintf("median %s %s · max %d", num(r.MedianAsks), r.label("ask"), r.MaxAsks)
	if r.MaxDay != "" {
		s += " (" + r.MaxDay + ")"
	}
	return s
}

func (r Report) table() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Guard report · %s → %s · policy %s (%s) · %d clients\n\n", r.Since, r.Until, Display(cmp.Or(r.Policy, "unknown")), Display(cmp.Or(r.Mode, "unknown")), r.Clients)
	fmt.Fprintf(&b, "%-16s%s\n%-16s%s\n\n", "Decisions", r.decisionsLine(), "Per day", r.perDayLine())
	for i, groups := range [][]Group{r.TopAsk, r.TopBlocked} {
		title := "Top " + r.label([]string{"ask", "block"}[i])
		if i == 0 {
			fmt.Fprintf(&b, "%-43s%5s   %s\n", title, "count", "rule")
		} else {
			b.WriteString(title + "\n")
		}
		for _, g := range groups {
			fmt.Fprintf(&b, "  %-41s%5d   %s\n", g.Action, g.N, Display(g.Rule))
		}
	}
	b.WriteString("\n")
	for _, s := range r.sections() {
		fmt.Fprintf(&b, "%-16s%s\n", s[0], s[1])
	}
	b.WriteString("\nSuggestions\n")
	for _, rec := range r.Recommendations {
		if rec.Rule != ruleReady {
			fmt.Fprintf(&b, "  • %s\n", rec.Text)
		}
	}
	for _, rec := range r.Recommendations {
		if rec.Rule == ruleReady {
			b.WriteString(rec.Text + "\n")
		}
	}
	return b.String()
}

// escape returns s as plain Markdown text, also inside a table cell: every character that could
// start markup or HTML is escaped, so that text of the log or the policy shows as it is.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\\`*_[]<>~|", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// code returns s as a code span for a table cell, or as escaped text where a code span cannot hold it.
func code(s string) string {
	if strings.ContainsAny(s, "`\\") {
		return escape(s)
	}
	return "`" + strings.ReplaceAll(s, "|", `\|`) + "`"
}

func (r Report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Guard report\n\n%s → %s · policy %s (%s) · %d clients\n\n", r.Since, r.Until, escape(Display(cmp.Or(r.Policy, "unknown"))), escape(Display(cmp.Or(r.Mode, "unknown"))), r.Clients)
	fmt.Fprintf(&b, "- Decisions: %s\n- Per day: %s\n", r.decisionsLine(), r.perDayLine())
	for _, s := range r.sections() {
		fmt.Fprintf(&b, "- %s: %s\n", s[0], escape(s[1]))
	}
	b.WriteString("\n## Asks per day\n\n| Day | Asks |\n|---|---:|\n")
	for _, d := range r.Days {
		fmt.Fprintf(&b, "| %s | %d |\n", d.Day, d.Asks)
	}
	for i, groups := range [][]Group{r.TopAsk, r.TopBlocked} {
		fmt.Fprintf(&b, "\n## Top %s\n\n| Action | Count | Rule |\n|---|---:|---|\n", r.label([]string{"ask", "block"}[i]))
		for _, g := range groups {
			fmt.Fprintf(&b, "| %s | %d | %s |\n", code(g.Action), g.N, escape(Display(g.Rule)))
		}
	}
	b.WriteString("\n## Suggestions\n\n")
	for _, rec := range r.Recommendations {
		fmt.Fprintf(&b, "- %s\n", escape(rec.Text))
	}
	return b.String()
}
