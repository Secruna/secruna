// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/pkg/schema"
)

// ErrMergeRefused is returned when results cannot be merged: an input that
// is not a valid secruna.scan/v1 result, a different major schema version,
// an upload projection, a repeated unit id, different modes or different
// fail-on thresholds. Its text never carries a value of an input.
var ErrMergeRefused = errors.New("report: merge refused")

// MaxMergeInputs is the largest number of results one merge reads.
const MaxMergeInputs = 10000

// maxScopedNotAssessed is the largest number of not-assessed entries that
// scopeNotAssessed adds in one merge. Units times run-wide entries of a
// hostile input would otherwise grow the report without limit.
const maxScopedNotAssessed = 200000

// mergePatterns are the forms a merge checks its inputs against.
type mergePatterns struct {
	// host is the form of a run.host usable in a unit id: the characters
	// of --unit-label, up to the 253 characters of a DNS name. Any other
	// host is untrusted text that would end up in every report format, so
	// its unit is named by position instead.
	host *regexp.Regexp
	// scanSchema is the schema member of a scan result; the group is the
	// major version.
	scanSchema *regexp.Regexp
}

// mergeFormsOnce compiles the forms on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var mergeFormsOnce = sync.OnceValues(func() (*mergePatterns, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &mergePatterns{
		host:       regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`),
		scanSchema: regexp.MustCompile(`^secruna\.scan/v([1-9][0-9]{0,5})$`),
	}, nil
})

// mergeForms returns the compiled merge forms.
func mergeForms() *mergePatterns {
	f, _ := mergeFormsOnce() // the error is always nil
	return f
}

// mergeIn is one decoded input.
type mergeIn struct {
	res       schema.Result
	tool      toolJSON
	run       runJSON
	units     []unitJSON
	inv       mergeInventory
	cov       map[string]CoverageEntry
	sum       summaryJSON
	baselined mergeBaselined
}

// mergeInventory is the inventory with the publish commands, which a scan
// does not write but a valid result may carry.
type mergeInventory struct {
	inventoryJSON
	Publish []PublishTool `json:"publish_tooling,omitempty"`
}

// mergeBaselined is the baselined member with every member of the schema.
type mergeBaselined struct {
	Baseline     string         `json:"baseline,omitempty"`
	Count        int            `json:"count"`
	BySeverity   map[string]int `json:"by_severity,omitempty"`
	Fixed        *int           `json:"fixed,omitempty"` // nil when the result does not record it
	Fingerprints []string       `json:"fingerprints,omitempty"`
}

// add adds the counts and fingerprints of b, one fingerprint per baselined
// finding. The baseline file name stays only when it is the same in both.
func (m *mergeBaselined) add(b mergeBaselined) {
	if b.Baseline != m.Baseline {
		m.Baseline = ""
	}

	m.Count += b.Count
	m.Fingerprints = append(m.Fingerprints, b.Fingerprints...)

	if b.Fixed != nil {
		fixed := *b.Fixed
		if m.Fixed != nil {
			fixed += *m.Fixed
		}

		m.Fixed = &fixed
	}

	for k, v := range b.BySeverity {
		if m.BySeverity == nil {
			m.BySeverity = map[string]int{}
		}

		m.BySeverity[k] += v
	}
}

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMergeRefused}, a...)...)
}

// decodeMergeInputs checks that every input is a secruna.scan/v1 result of
// one major version and decodes it.
func decodeMergeInputs(inputs [][]byte) ([]mergeIn, error) {
	if len(inputs) == 0 || len(inputs) > MaxMergeInputs {
		return nil, refused("between 1 and %d results are needed", MaxMergeInputs)
	}

	major := ""

	for i, data := range inputs {
		var head struct{ Schema string }
		if json.Unmarshal(data, &head) != nil {
			return nil, refused("result %d is not JSON", i+1)
		}

		m := mergeForms().scanSchema.FindStringSubmatch(head.Schema)
		if m == nil {
			return nil, refused("result %d is not a secruna.scan result", i+1)
		}

		if major != "" && m[1] != major {
			return nil, refused("results have different major schema versions")
		}

		major = m[1]
	}

	if major != "1" {
		return nil, refused("schema version v%s is not supported", major)
	}

	out := make([]mergeIn, len(inputs))

	for i, data := range inputs {
		if err := schema.Validate(schema.ScanV1, data); err != nil {
			return nil, refused("result %d does not validate against secruna.scan/v1", i+1)
		}

		in := &out[i]

		var run struct {
			Projection string `json:"projection"`
		}

		err := errors.Join(json.Unmarshal(data, &in.res), json.Unmarshal(in.res.Tool, &in.tool),
			json.Unmarshal(in.res.Run, &in.run), json.Unmarshal(in.res.Run, &run),
			json.Unmarshal(in.res.Units, &in.units), json.Unmarshal(in.res.Inventory, &in.inv),
			json.Unmarshal(in.res.Coverage, &in.cov), json.Unmarshal(in.res.Summary, &in.sum),
			json.Unmarshal(in.res.Baselined, &in.baselined))
		if err != nil {
			return nil, refused("result %d does not decode", i+1)
		}

		if run.Projection == "upload" {
			return nil, refused("result %d is an upload projection", i+1)
		}
	}

	return out, nil
}

// unitNames returns, per input, the new id of each renamed unit: a unit
// "user" becomes user:<run.host> when the host matches the merge host form, otherwise
// user:<n> with n the 1-based position of the input (scan-engine §6.6).
// Every other unit keeps its id. A unit id that repeats across inputs is
// refused.
func unitNames(ins []mergeIn) ([]map[string]string, error) {
	seen := map[string]bool{}
	out := make([]map[string]string, len(ins))

	for i, in := range ins {
		out[i] = map[string]string{}

		for _, u := range in.units {
			id := u.ID
			if id == "user" {
				id = "user:" + strconv.Itoa(i+1)
				if mergeForms().host.MatchString(in.run.Host) {
					id = "user:" + in.run.Host
				}

				out[i][u.ID] = id
			}

			if seen[id] {
				return nil, refused("unit id repeated across results")
			}

			seen[id] = true
		}
	}

	return out, nil
}

// mergedClient fills the members of a client record that a valid input may
// leave out but the merged report always carries: version_source (the
// schema makes it optional; a record with a version was detected with
// --detect-versions, any other is not_detected) and also_read_by (an empty
// list, not null). A value the schema does not list is replaced the same
// way, so the merged report always validates.
func mergedClient(c clientJSON) clientJSON {
	switch {
	case c.VersionSource == "detect_versions" || c.VersionSource == "not_detected":
	case c.Version != "":
		c.VersionSource = "detect_versions"
	default:
		c.VersionSource = "not_detected"
	}

	if c.AlsoReadBy == nil {
		c.AlsoReadBy = []string{}
	}

	return c
}

// mergeFindingID is the finding id of scan-engine §5.1 for a renamed unit.
func mergeFindingID(unit, fingerprint string) string {
	sum := sha256.Sum256([]byte(unit + "\n" + fingerprint))
	return "f_" + hex.EncodeToString(sum[:6])
}

// renameFinding moves f to its new unit; the fingerprint is unchanged, so a
// secret found on two devices stays two findings in two units.
func renameFinding(f *schema.Finding, names map[string]string) {
	if id, ok := names[f.Unit]; ok {
		f.Unit, f.ID = id, mergeFindingID(id, f.Fingerprint)
	}
}

func rename(unit string, names map[string]string) string {
	if id, ok := names[unit]; ok {
		return id
	}

	return unit
}

// scopeNotAssessed returns the merged entries of one not-assessed entry of
// an input with the given units. An entry with a unit moves to its new unit.
// An entry without one speaks for the whole run of its input only, so it
// becomes one entry per unit of that input; left as it is, it would read as
// a gap of every other result too. It stays without a unit when it names a
// file and the input has several units (the file belongs to one of them, not
// known which), when the input has no unit, and when more than room entries
// would be added: all of these report less coverage, never more.
func scopeNotAssessed(na schema.NotAssessed, units []unitJSON, names map[string]string, room int) []schema.NotAssessed {
	if na.Unit != "" {
		na.Unit = rename(na.Unit, names)
		return []schema.NotAssessed{na}
	}

	if len(units) == 0 || len(units) > 1 && na.Path != "" || len(units)-1 > room {
		return []schema.NotAssessed{na}
	}

	out := make([]schema.NotAssessed, len(units))
	for i, u := range units {
		out[i] = na
		out[i].Unit = rename(u.ID, names)
	}

	return out
}

// unassessedRules returns, for the coverage only, a run-wide entry for each
// rule that some results lack and that no unit of the others assessed: a
// result without the rule is no evidence that the rule was assessed. rules
// maps a rule to its categories, ruleUnits to the units of the results that
// have it; total is the number of units of the merge.
func unassessedRules(rules, ruleUnits map[string][]string, total int, notAssessed []schema.NotAssessed) []schema.NotAssessed {
	var out []schema.NotAssessed

	for _, id := range slices.Sorted(maps.Keys(rules)) {
		if len(ruleUnits[id]) == total {
			continue // every unit has the rule: Coverage decides
		}

		gaps := map[string]bool{}

		for _, na := range notAssessed {
			broad := na.RuleID == "" && na.Path == "" && (na.ASI == "" || slices.Contains(rules[id], na.ASI))
			if na.RuleID == id || broad {
				gaps[na.Unit] = true
			}
		}

		if !slices.ContainsFunc(ruleUnits[id], func(u string) bool { return !gaps[u] }) {
			out = append(out, schema.NotAssessed{RuleID: id, Reason: "rule_skipped"})
		}
	}

	return out
}

// Merge merges scan results, given as raw JSON in argument order, into one
// organisation report (scan-engine §6.6, FR-2.15): units are concatenated
// and user units renamed (unitNames); inventories, findings, suppressed,
// not-assessed entries and diagnostics are united, never de-duplicated
// across units; a not-assessed entry of a whole run is attributed to the
// units of its input (scopeNotAssessed); coverage, summary and assessment
// are recomputed (summary fail_on_count is the sum of the inputs' counts);
// run.mode is the common mode. The tool member is that of the first input;
// different rule versions and different binary versions are recorded in
// run.flags as merged_rules_versions and merged_tool_versions. A comparison
// and a lock check speak for one run and are not merged; run.flags names
// them as merged_dropped_members. Refusals wrap ErrMergeRefused; an
// internal failure wraps ErrInvalid.
func Merge(inputs [][]byte) (schema.Result, error) {
	ins, err := decodeMergeInputs(inputs)
	if err != nil {
		return schema.Result{}, err
	}

	names, err := unitNames(ins)
	if err != nil {
		return schema.Result{}, err
	}

	r, err := mergeRun(ins)
	if err != nil {
		return schema.Result{}, err
	}

	var (
		units       = []unitJSON{}
		findings    []schema.Finding
		suppressed  = []schema.Suppressed{}
		notAssessed = []schema.NotAssessed{}
		diags       = []schema.Diagnostic{}
		inv         = mergeInventory{inventoryJSON: inventoryJSON{Clients: []clientJSON{}, MCPServers: []MCPServerRecord{}, Workflows: []workflowJSON{}, ConfigRoots: []configRootJSON{}}}
		rules       = map[string][]string{} // rule id: its categories
		ruleUnits   = map[string][]string{} // rule id: the units of the inputs that have it
		hidden      int
		failOn      int
		room        = maxScopedNotAssessed
		baselined   = mergeBaselined{Baseline: ins[0].baselined.Baseline}
	)

	for i, in := range ins {
		n := names[i]

		for _, u := range in.units {
			u.ID, u.Root = rename(u.ID, n), ""
			units = append(units, u)
		}

		for _, f := range in.res.Findings {
			renameFinding(&f, n)
			findings = append(findings, f)
		}

		for _, s := range in.res.Suppressed {
			renameFinding(&s.Finding, n)
			s.Suppression.Unit = rename(s.Suppression.Unit, n)
			suppressed = append(suppressed, s)
		}

		for _, na := range in.res.NotAssessed {
			scoped := scopeNotAssessed(na, in.units, n, room)
			room -= len(scoped) - 1
			notAssessed = append(notAssessed, scoped...)
		}

		for _, d := range in.res.Diagnostics {
			d.Unit = rename(d.Unit, n)
			diags = append(diags, d)
		}

		for _, c := range in.inv.Clients {
			c.Unit = rename(c.Unit, n)
			inv.Clients = append(inv.Clients, mergedClient(c))
		}

		for _, s := range in.inv.MCPServers {
			s.Unit = rename(s.Unit, n)
			inv.MCPServers = append(inv.MCPServers, s)
		}

		for _, w := range in.inv.Workflows {
			w.Unit = rename(w.Unit, n)
			inv.Workflows = append(inv.Workflows, w)
		}

		for _, p := range in.inv.Publish {
			p.Unit = rename(p.Unit, n)
			inv.Publish = append(inv.Publish, p)
		}

		for _, c := range in.inv.ConfigRoots {
			if !slices.Contains(inv.ConfigRoots, c) {
				inv.ConfigRoots = append(inv.ConfigRoots, c)
			}
		}

		has := map[string]bool{}

		for asi, e := range in.cov {
			for _, id := range e.Rules {
				has[id] = true

				if !slices.Contains(rules[id], asi) {
					rules[id] = append(rules[id], asi)
				}
			}
		}

		for id := range has {
			for _, u := range in.units {
				ruleUnits[id] = append(ruleUnits[id], rename(u.ID, n))
			}
		}

		hidden += in.sum.Hidden
		failOn += in.sum.FailOnCount
		baselined.add(in.baselined)
	}

	// Each input is already in the order of scan-engine §5.7 and unit ids
	// are disjoint, so a stable sort by unit gives the order of the merge.
	byUnit := func(a, b string) int { return strings.Compare(a, b) }
	slices.SortStableFunc(inv.Clients, func(a, b clientJSON) int { return byUnit(a.Unit, b.Unit) })
	slices.SortStableFunc(inv.MCPServers, func(a, b MCPServerRecord) int { return byUnit(a.Unit, b.Unit) })
	slices.SortStableFunc(inv.Workflows, func(a, b workflowJSON) int { return byUnit(a.Unit, b.Unit) })
	slices.SortStableFunc(inv.Publish, func(a, b PublishTool) int { return byUnit(a.Unit, b.Unit) })
	slices.SortFunc(inv.ConfigRoots, func(a, b configRootJSON) int {
		return cmp.Or(strings.Compare(a.Client, b.Client), strings.Compare(a.Root, b.Root),
			strings.Compare(a.Variable, b.Variable), strings.Compare(strconv.FormatBool(a.Active), strconv.FormatBool(b.Active)))
	})
	slices.SortFunc(units, func(a, b unitJSON) int { return strings.Compare(a.ID, b.ID) })
	slices.SortStableFunc(suppressed, func(a, b schema.Suppressed) int { return compareFinding(a.Finding, b.Finding) })
	slices.SortFunc(notAssessed, compareNotAssessed)
	slices.SortFunc(diags, compareDiagnostic)
	slices.Sort(baselined.Fingerprints)

	findings, err = sortedFindings(findings)
	if err != nil {
		return schema.Result{}, fmt.Errorf("%w: %w", ErrMergeRefused, err)
	}

	unitIDs := make([]string, 0, len(units))
	for _, u := range units {
		unitIDs = append(unitIDs, u.ID)
	}

	ruleInfo := make([]RuleInfo, 0, len(rules))
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		ruleInfo = append(ruleInfo, RuleInfo{ID: id, ASI: rules[id]})
	}

	r.Units = len(units)
	m := members{tool: ins[0].tool, run: r, units: units, inventory: inv.inventoryJSON, summary: summary(findings, hidden)}
	m.summary.Suppressed = len(suppressed)
	m.summary.Baselined = baselined.Count
	// counts_for_fail_on is optional on a finding, so each input's own
	// count is kept rather than recounted to fewer.
	m.summary.FailOnCount = failOn
	m.coverage = Coverage(CoverageInput{
		Version: ins[0].tool.Version, Rules: ruleInfo, Findings: findings,
		NotAssessed: slices.Concat(notAssessed, unassessedRules(rules, ruleUnits, len(units), notAssessed)),
		Units:       unitIDs, Complete: r.Complete,
	})

	res := schema.Result{
		Schema: "secruna.scan/v1", Findings: findings, Suppressed: suppressed,
		NotAssessed: notAssessed, Diagnostics: diags,
	}

	if err := m.encode(&res); err != nil {
		return schema.Result{}, err
	}

	if res.Inventory, err = json.Marshal(inv); err != nil {
		return schema.Result{}, fmt.Errorf("%w: encode inventory: %w", ErrInvalid, err)
	}

	if res.Baselined, err = json.Marshal(baselined); err != nil {
		return schema.Result{}, fmt.Errorf("%w: encode baselined: %w", ErrInvalid, err)
	}

	if res.Assessment, err = Assessment(res); err != nil {
		return schema.Result{}, err
	}

	return res, nil
}

// mergeRun computes the merged run member. Scope is the common scope or
// all; mode and fail_on must be common; the run is complete, deterministic
// or network-free only if every input is; counts are summed, lists united
// and sorted, the exit code is the highest; os is kept only when common;
// host and roots are dropped because they belong to one device.
func mergeRun(ins []mergeIn) (runJSON, error) {
	first := ins[0].run
	r := runJSON{
		Scope: first.Scope, Mode: first.Mode, Deterministic: true, Complete: true,
		FailOn: first.FailOn, OS: first.OS, Flags: []string{}, NetworkHosts: []string{}, Executed: []string{},
	}

	var rulesVersions, toolVersions []string

	for _, in := range ins {
		x := in.run
		if x.Mode != r.Mode {
			return runJSON{}, refused("results have different modes")
		}

		if x.FailOn != r.FailOn {
			return runJSON{}, refused("results have different --fail-on thresholds")
		}

		if x.Scope != r.Scope {
			r.Scope = "all"
		}

		if x.OS != r.OS {
			r.OS = ""
		}

		r.Deterministic = r.Deterministic && x.Deterministic
		r.Complete = r.Complete && x.Complete
		r.NetworkUsed = r.NetworkUsed || x.NetworkUsed
		r.FilesExamined += x.FilesExamined
		r.ExitCode = max(r.ExitCode, x.ExitCode)
		r.Flags = append(r.Flags, x.Flags...)
		r.NetworkHosts = append(r.NetworkHosts, x.NetworkHosts...)
		r.Executed = append(r.Executed, x.Executed...)
		rulesVersions = append(rulesVersions, in.tool.RulesVersion)
		toolVersions = append(toolVersions, in.tool.Version)
	}

	if !r.Complete {
		r.IncompleteReason = "at least one merged result is incomplete"
	}

	for _, s := range []*[]string{&r.Flags, &r.NetworkHosts, &r.Executed} {
		slices.Sort(*s)
		*s = slices.Compact(*s)
	}

	r.Flags = append(r.Flags, versionsFlag("merged_rules_versions", rulesVersions)...)
	r.Flags = append(r.Flags, versionsFlag("merged_tool_versions", toolVersions)...)
	r.Flags = append(r.Flags, droppedFlag(ins)...)

	return r, nil
}

// droppedFlag is the run.flags entry that names the members an input has and
// the merged result lacks, or none: a comparison names new findings without
// their unit, and a lock check has one path and one status.
func droppedFlag(ins []mergeIn) []string {
	var names []string

	if slices.ContainsFunc(ins, func(in mergeIn) bool { return len(in.res.Comparison) != 0 }) {
		names = append(names, "comparison")
	}

	if slices.ContainsFunc(ins, func(in mergeIn) bool { return len(in.res.Lock) != 0 }) {
		names = append(names, "lock")
	}

	if len(names) == 0 {
		return nil
	}

	return []string{"merged_dropped_members=" + strings.Join(names, ",")}
}

// versionsFlag is the run.flags entry name=<versions> in sorted order, or
// none when every version is the same.
func versionsFlag(name string, versions []string) []string {
	slices.Sort(versions)

	if versions = slices.Compact(versions); len(versions) < 2 {
		return nil
	}

	return []string{name + "=" + strings.Join(versions, ",")}
}
