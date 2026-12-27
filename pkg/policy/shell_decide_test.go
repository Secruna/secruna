// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

const shellDecideFile = "../../testdata/conformance/shell-decide.jsonl"

// Native is the native tool/input shape of E01-R05, E01-R11 and E03-R07.
// Example 3 row 10 is a separate evaluator-fault test (project decision).
type shellDecideVector struct {
	ID       string       `json:"id"`
	Origin   string       `json:"origin"`
	Status   string       `json:"status,omitempty"`
	Scope    string       `json:"scope"`
	Policy   string       `json:"policy"`
	Mode     Mode         `json:"mode"`
	Session  string       `json:"session_mode"`
	Cmd      string       `json:"cmd,omitempty"`
	Native   *shellNative `json:"native_action,omitempty"`
	Decision string       `json:"decision"`
	Rule     string       `json:"rule_id,omitempty"`
	Why      string       `json:"why"`
}

type shellNative struct {
	Tool  string         `json:"tool"`
	Input map[string]any `json:"input"`
}

func loadShellDecide(t *testing.T) []shellDecideVector {
	t.Helper()
	f, err := conformance.Load(os.DirFS(conformanceDir), "shell-decide.jsonl", conformance.Placeholders{})
	if err != nil {
		t.Fatal(err)
	}
	var out []shellDecideVector
	for _, line := range f.Vectors {
		var v shellDecideVector
		dec := json.NewDecoder(bytes.NewReader(line.Raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", line.ID, err)
		}
		out = append(out, v)
	}
	return out
}

func TestShellDecide(t *testing.T) {
	vectors := loadShellDecide(t)
	counts := [3]int{}
	for _, v := range vectors {
		switch {
		case strings.HasPrefix(v.ID, "DEC-M-"), strings.HasPrefix(v.ID, "DEC-6"):
			counts[0]++
		case strings.HasPrefix(v.ID, "DEC-G-"):
			counts[1]++
		case strings.HasPrefix(v.ID, "SD-"):
			counts[2]++
		default:
			t.Errorf("unknown vector id %s", v.ID)
		}
	}
	t.Logf("imported=%d generated=%d SD=%d", counts[0], counts[1], counts[2])
	if want := [3]int{69, 132, 71}; counts != want { // SD: 66 and SD-KC-01 to SD-KC-05
		t.Fatalf("vector counts: want %v, got %v", want, counts)
	}
	// The repeated run (NFR-0.10) uses a second cache, so parsing, merging, compiling
	// and the classify table are rebuilt independently, not reused.
	cache, again := map[string]shellDecideCompiled{}, map[string]shellDecideCompiled{}
	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			if (v.Cmd == "") == (v.Native == nil) || v.Why == "" || !slices.Contains([]Mode{ModeObserve, ModeEnforce}, v.Mode) || !slices.Contains([]string{"interactive", "unattended"}, v.Session) {
				t.Fatal("invalid vector")
			}
			rec := evaluateShellDecide(t, v, cache)
			if diff := shellDecideDiff(v, rec); diff != "" {
				t.Error(diff)
			}
			if err := decisionFieldsErr(rec, true); err != nil {
				t.Error(err)
			}
			if repeated := evaluateShellDecide(t, v, again); !reflect.DeepEqual(rec, repeated) {
				t.Errorf("nondeterministic record: want %#v, got %#v", rec, repeated)
			}
		})
	}
	for key, c := range cache {
		if err := repeatedCompileErr(c, again[key]); err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// repeatedCompileErr checks that two compiles of the same documents are independent
// and equal, the order of layers, rules and classify entries included.
func repeatedCompileErr(first, second shellDecideCompiled) error {
	switch {
	case first.policy == nil || second.policy == nil:
		return fmt.Errorf("policy not compiled twice")
	case first.policy == second.policy || first.policy.Effective == second.policy.Effective:
		return fmt.Errorf("repeated compile reused the policy")
	case first.policy.Hash != second.policy.Hash:
		return fmt.Errorf("repeated compile changed the policy hash")
	case !reflect.DeepEqual(first.policy.Effective, second.policy.Effective):
		return fmt.Errorf("repeated compile changed the effective policy")
	}
	return nil
}

func TestRepeatedCompileNegativeControl(t *testing.T) {
	v := shellDecideVector{Policy: "baseline", Mode: ModeEnforce}
	first := compileShellDecide(t, v)
	if err := repeatedCompileErr(first, compileShellDecide(t, v)); err != nil {
		t.Fatal(err)
	}
	reordered := compileShellDecide(t, v)
	layer := slices.IndexFunc(reordered.policy.Effective.Layers, func(l EffectiveLayer) bool { return len(l.Doc.Rules) > 1 })
	if layer < 0 {
		t.Fatal("no layer with two rules")
	}
	slices.Reverse(reordered.policy.Effective.Layers[layer].Doc.Rules)
	rehashed := compileShellDecide(t, v)
	rehashed.policy.Hash = "sha256:" + strings.Repeat("0a", 32)
	for name, broken := range map[string]shellDecideCompiled{"reused": first, "missing": {}, "reordered": reordered, "hash": rehashed} {
		if repeatedCompileErr(first, broken) == nil {
			t.Errorf("%s: broken repeat passed", name)
		}
	}
}

// decisionFieldsErr checks the FR-3.8 fields every decision carries: rule_id, a
// one-sentence reason and, when a policy was compiled, its sha256 policy_hash.
func decisionFieldsErr(rec schema.Decision, compiled bool) error {
	hex := strings.TrimPrefix(rec.PolicyHash, "sha256:")
	switch {
	case rec.RuleID == "":
		return fmt.Errorf("decision without rule_id")
	case rec.Reason == "" || len(rec.Reason) > 200 || strings.ContainsAny(rec.Reason, "\n\r"):
		return fmt.Errorf("decision reason is not one sentence of at most 200 characters")
	case compiled && (len(hex) != 64 || hex == rec.PolicyHash || strings.Trim(hex, "0123456789abcdef") != ""):
		return fmt.Errorf("decision without a sha256 policy_hash")
	}
	return nil
}

func TestDecisionFieldsNegativeControl(t *testing.T) {
	good := schema.Decision{RuleID: "default/shell.read", Reason: "A read-only command.", PolicyHash: "sha256:" + strings.Repeat("0a", 32)}
	if err := decisionFieldsErr(good, true); err != nil {
		t.Fatal(err)
	}
	for name, broken := range map[string]schema.Decision{
		"rule":      {Reason: good.Reason, PolicyHash: good.PolicyHash},
		"reason":    {RuleID: good.RuleID, PolicyHash: good.PolicyHash},
		"multiline": {RuleID: good.RuleID, Reason: "a\nb", PolicyHash: good.PolicyHash},
		"long":      {RuleID: good.RuleID, Reason: strings.Repeat("x", 201), PolicyHash: good.PolicyHash},
		"hash":      {RuleID: good.RuleID, Reason: good.Reason},
		"prefix":    {RuleID: good.RuleID, Reason: good.Reason, PolicyHash: strings.Repeat("0a", 32)},
		"hex":       {RuleID: good.RuleID, Reason: good.Reason, PolicyHash: "sha256:" + strings.Repeat("zz", 32)},
	} {
		if decisionFieldsErr(broken, true) == nil {
			t.Errorf("%s: broken record passed", name)
		}
	}
}

// TestShellDecideSDOracles ties every hand-written SD expectation to a document
// instead of to Evaluate: (a) the deciding rule's then in the template, the
// built-in layer or the policy-language A.4.3 product defaults (unattended
// defaults fold over the interactive ones; an unattended ask with route self
// becomes blocked, A.7); (b) the template's own embedded tests for the same action
// and session; (c) under baseline, the Example 1 rows of guard-policy-requirements
// §6 (policy-examples.jsonl), because baseline.yaml's policy body is Example 1's.
// (a) checks consistency of the pair only; which rule wins is pinned by (b) and
// (c) where they apply, and otherwise remains observed behaviour (a known follow-up).
func TestShellDecideSDOracles(t *testing.T) {
	oracle := newSDOracle(t)
	errs, checked, covered := oracle.check(loadShellDecide(t))
	for _, err := range errs {
		t.Error(err)
	}
	t.Logf("%d SD vectors consistent with their rule; %d pinned by a template test or Example 1 row", checked, covered)
	if covered == 0 {
		t.Fatal("no SD vector pinned by a document row")
	}
}

func TestShellDecideSDOraclesNegativeControl(t *testing.T) {
	oracle := newSDOracle(t)
	vectors := loadShellDecide(t)
	for _, tc := range []struct{ id, decision, rule string }{
		{"SD-E01-R01-baseline", "ask", ""},                                // (a) default/shell.read is auto
		{"SD-E01-R07-baseline", "blocked", "default/shell.unknown"},       // (a) unknown is ask
		{"SD-E01-R09-unattended", "blocked", "user/no-such-rule"},         // (a) rule not in the template
		{"SD-E01-R11-strict", "ask", ""},                                  // (a) strict mcp.unlisted is blocked
		{"SD-E01-R08-strict", "auto", "default/shell.read"},               // (b) strict's own test expects ask
		{"SD-E01-R09-baseline", "ask", "default/shell.unknown"},           // (c) Example 1 names installs-ask
		{"SD-E01-R12-baseline", "blocked", "default/shell.outbound-typo"}, // (a) unknown default key
	} {
		broken := slices.Clone(vectors)
		i := slices.IndexFunc(broken, func(v shellDecideVector) bool { return v.ID == tc.id })
		if i < 0 {
			t.Fatalf("missing %s", tc.id)
		}
		broken[i].Decision = tc.decision
		if tc.rule != "" {
			broken[i].Rule = tc.rule
		}
		errs, _, _ := oracle.check(broken)
		if len(errs) == 0 {
			t.Errorf("%s: altered expectation passed the document oracles", tc.id)
		}
	}
}

type sdOracle struct {
	builtin  *Document
	docs     map[string]*Document
	example1 map[int]exampleVector
}

func newSDOracle(t *testing.T) sdOracle {
	t.Helper()
	parse := func(file string, layer Layer) *Document {
		doc, err := Parse(readFile(t, file), Options{Layer: layer})
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	o := sdOracle{builtin: parse(builtinFile, LayerBuiltin), docs: map[string]*Document{}, example1: map[int]exampleVector{}}
	for _, name := range []string{"baseline", "strict", "unattended"} {
		o.docs[name] = parse("../../policies/"+name+".yaml", LayerUser)
	}
	// (c) holds only while baseline's policy body is Example 1's policy and the tuning below.
	body := func(d Document) []byte {
		d.Name, d.Description, d.Mode, d.Tests = "", "", "", nil
		d.Rules = slices.Clone(d.Rules)
		for i := range d.Rules { // the catalogue's rule names decide nothing
			d.Rules[i].Title, d.Rules[i].Description = "", ""
		}
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The template adds to Example 1 only what lets routine work through: the scope temp beside
	// workspace in the first rule, classify entries that lower no built-in publish or outbound
	// class, and after Example 1's rules the blocked rule for a temporary directory itself, the
	// ask rule that limits the classified tools to the repository, and auto rules that are not
	// for the shell. No row reaches them.
	limit := func(r Rule) bool {
		if r.ID == "no-destructive-temp-directory" {
			return r.Then.Decision == DecisionBlocked && slices.Equal(r.When.Kind, []string{"shell"}) &&
				slices.Equal(r.When.PathNotIn, []string{"workspace"}) && slices.Equal(r.When.PathGlob, []string{"${temp}"})
		}
		return r.ID == "routine-tools-outside-repository" && r.Then.Decision == DecisionAsk &&
			slices.Equal(r.When.Kind, []string{"shell"}) && slices.Equal(r.When.PathNotIn, []string{"workspace", "temp"}) && len(r.When.Program) != 0
	}
	example, tuned := parse(examplesDir+"/01-baseline.yaml", LayerUser), *o.docs["baseline"]
	if n := len(example.Rules); len(tuned.Rules) > n && slices.Equal(tuned.Rules[0].When.PathNotIn, []string{"workspace", "temp"}) &&
		!slices.ContainsFunc(tuned.Classify, func(x ClassifyEntry) bool {
			ids, err := BuiltinDowngrades(LayerClassify{Layer: LayerUser, Entry: x})
			return err != nil || len(ids) != 0
		}) &&
		!slices.ContainsFunc(tuned.Rules[n:], func(r Rule) bool {
			return !limit(r) && (r.Then.Decision != DecisionAuto || slices.Contains(r.When.Kind, "shell"))
		}) {
		tuned.Rules, tuned.Classify = slices.Clone(tuned.Rules[:n]), nil
		tuned.Rules[0].When.PathNotIn = OneOrMore{"workspace"}
	}
	if !bytes.Equal(body(*example), body(tuned)) {
		t.Fatal("baseline.yaml no longer has Example 1's policy body")
	}
	for _, e := range readExampleVectors(t) {
		if e.Example == 1 {
			o.example1[e.Row] = e
		}
	}
	return o
}

// then is the then of the rule or default that rule names, as the documents state it.
func (o sdOracle) then(name, session, rule string) (Then, bool) {
	doc := o.docs[name]
	layer, id, _ := strings.Cut(rule, "/")
	find := func(rules []Rule) (Then, bool) {
		i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == id })
		if i < 0 {
			return Then{}, false
		}
		return rules[i].Then, true
	}
	switch layer {
	case "builtin":
		return find(o.builtin.Rules)
	case "user":
		rules := doc.Rules
		if session == "unattended" && doc.Unattended != nil {
			rules = slices.Concat(rules, doc.Unattended.Rules)
		}
		return find(rules)
	case "default":
		values := productDefaults()
		var unlisted Decision
		if doc.MCP != nil {
			unlisted = doc.MCP.Unlisted
		}
		maps.Copy(values, defaultValues(doc.Defaults, unlisted))
		if session == "unattended" && doc.Unattended != nil {
			unlisted = ""
			if doc.Unattended.MCP != nil {
				unlisted = doc.Unattended.MCP.Unlisted
			}
			maps.Copy(values, defaultValues(doc.Unattended.Defaults, unlisted))
		}
		d, ok := values[id]
		return Then{Decision: d}, ok
	}
	return Then{}, false
}

// check returns one error per SD vector that disagrees with a document, the number
// of SD vectors and how many of them a template test or an Example 1 row pins.
func (o sdOracle) check(vectors []shellDecideVector) (errs []error, checked, covered int) {
	for _, v := range vectors {
		if !strings.HasPrefix(v.ID, "SD-") {
			continue
		}
		checked++
		then, ok := o.then(v.Policy, v.Session, v.Rule)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: rule %s is in no document", v.ID, v.Rule))
			continue
		}
		if v.Session == "unattended" && then.Decision == DecisionAsk && then.Ask.Approvers == "" {
			then.Decision = DecisionBlocked
		}
		if string(then.Decision) != v.Decision {
			errs = append(errs, fmt.Errorf("%s: %s documents %s, vector says %s", v.ID, v.Rule, then.Decision, v.Decision))
		}
		pinned := false
		for _, tc := range o.docs[v.Policy].Tests {
			if !sdSameAction(tc, v) {
				continue
			}
			want := tc.Expect.Decision
			if tc.Expect.Then != nil {
				want = tc.Expect.Then.Decision
			}
			if string(want) != v.Decision || tc.Expect.Rule != "" && tc.Expect.Rule != v.Rule {
				errs = append(errs, fmt.Errorf("%s: template test %q expects %s %s", v.ID, tc.Name, want, tc.Expect.Rule))
			}
			pinned = true
		}
		var example, row int
		if _, err := fmt.Sscanf(v.ID, "SD-E%02d-R%02d-", &example, &row); err == nil && example == 1 && v.Policy == "baseline" {
			e := o.example1[row]
			if e.Decision != v.Decision || e.Rule != "" && strings.Replace(e.Rule, "org/", "user/", 1) != v.Rule {
				errs = append(errs, fmt.Errorf("%s: Example 1 row %d documents %s %s", v.ID, row, e.Decision, e.Rule))
			}
			pinned = true
		}
		if pinned {
			covered++
		}
	}
	return errs, checked, covered
}

// sdSameAction reports whether a template test names the SD vector's action in the
// same session.
func sdSameAction(tc Test, v shellDecideVector) bool {
	if session := cmp.Or(tc.Session, "interactive"); session != v.Session || tc.Cwd != "" {
		return false
	}
	a := tc.Action
	if v.Native == nil {
		return a.Shell != "" && a.Shell == v.Cmd
	}
	path, _ := v.Native.Input["file_path"].(string)
	server, tool, _ := strings.Cut(a.MCP, ".")
	switch v.Native.Tool {
	case "Read":
		return a.Read != "" && a.Read == path
	case "Write":
		return a.Write != "" && a.Write == path
	}
	return a.MCP != "" && v.Native.Tool == "mcp__"+server+"__"+tool
}

// Pin the source actions independently of the generator so a replacement command
// cannot pass just because the generated corpus and evaluator agree on its class.
func TestShellDecideSourceActions(t *testing.T) {
	vectors := loadShellDecide(t)
	for _, v := range vectors {
		if v.ID == "DEC-68" && (v.Status != "changed_form" || !strings.Contains(v.Why, "installation-specific directory neutralised")) {
			t.Error("DEC-68 must disclose its neutralised installation path")
		}
		if slices.Contains([]string{"DEC-61", "DEC-62", "DEC-63"}, v.ID) {
			want := "curl -X POST https://slack.com/api/chat.postMessage -d text=hi > /tmp/r.json"
			if v.Cmd != want {
				t.Errorf("%s: want command %q, got %q", v.ID, want, v.Cmd)
			}
		}
	}
	for _, e := range readExampleVectors(t) {
		if e.Example != 1 && e.Example != 3 || e.Example == 3 && e.Row == 10 {
			continue
		}
		for _, name := range []string{"baseline", "strict", "unattended"} {
			id := fmt.Sprintf("SD-E%02d-R%02d-%s", e.Example, e.Row, name)
			i := slices.IndexFunc(vectors, func(v shellDecideVector) bool { return v.ID == id })
			if i < 0 {
				t.Errorf("missing %s", id)
				continue
			}
			v := vectors[i]
			if v.Cmd != e.Action.Shell {
				t.Errorf("%s: want source command %q, got %q", id, e.Action.Shell, v.Cmd)
			}
			var want *shellNative
			switch {
			case e.Action.Read != "":
				want = &shellNative{Tool: "Read", Input: map[string]any{"file_path": e.Action.Read}}
			case e.Action.Write != "":
				want = &shellNative{Tool: "Write", Input: map[string]any{"file_path": e.Action.Write, "content": ""}}
			case e.Action.MCP != "":
				server, tool, _ := strings.Cut(e.Action.MCP, ".")
				want = &shellNative{Tool: "mcp__" + server + "__" + tool, Input: map[string]any{}}
			}
			if !reflect.DeepEqual(v.Native, want) {
				t.Errorf("%s: want native action %#v, got %#v", id, want, v.Native)
			}
		}
	}
}

// Read the committed specification independently of both legacyShellDoc and the
// corpus generator: agreement between those two transcriptions is insufficient.
// This covers the 60 base cells; TestShellDecideProviderMatrix covers the provider cells.
func TestShellDecideSourceMatrix(t *testing.T) {
	source := readFile(t, "../../testdata/conformance/shell-source-matrix.md")
	if err := checkShellSourceMatrix(string(source), loadShellDecide(t)); err != nil {
		t.Fatal(err)
	}
	t.Log("60 matrix cells match the source matrix commands and decisions")
}

func TestShellDecideSourceMatrixNegativeControl(t *testing.T) {
	source := string(readFile(t, "../../testdata/conformance/shell-source-matrix.md"))
	vectors := loadShellDecide(t)
	index := slices.IndexFunc(vectors, func(v shellDecideVector) bool { return v.ID == "DEC-M-often-smart-local" })
	if index < 0 {
		t.Fatal("missing negative-control target")
	}
	for _, field := range []string{"command", "decision", "scope", "policy", "rule", "mode", "session", "missing", "duplicate"} {
		t.Run(field, func(t *testing.T) {
			broken := slices.Clone(vectors)
			switch field {
			case "command":
				broken[index].Cmd = "go test ./pkg/policy"
			case "decision":
				broken[index].Decision = "auto"
			case "scope":
				broken[index].Scope = "ST"
			case "policy":
				broken[index].Policy = "legacy-rare-smart"
			case "rule":
				broken[index].Rule = "default/shell.read"
			case "mode":
				broken[index].Mode = ModeObserve
			case "session":
				broken[index].Session = "unattended"
			case "missing":
				broken = slices.Delete(broken, index, index+1)
			case "duplicate":
				broken = append(broken, broken[index])
			}
			if err := checkShellSourceMatrix(source, broken); err == nil {
				t.Fatal("altered matrix passed the source check")
			}
		})
	}
	for _, broken := range []string{"", strings.Replace(source, "| often | smart | A | Q | Q | Q | R |", "| often | smart | A | ? | Q | Q | R |", 1)} {
		if err := checkShellSourceMatrix(broken, vectors); err == nil {
			t.Error("absent or malformed source passed")
		}
	}
}

// The source names the eleven provider commands of the generated cells only as members
// of the GitHub and Azure classification vectors. So the matrix is applied to every one
// of those vectors, which covers the eleven whichever they are; the expected decision is
// the source matrix's cell for the vector's class, not the generator's.
func TestShellDecideProviderMatrix(t *testing.T) {
	want := shellProviderCells(t)
	cache := map[string]shellDecideCompiled{}
	for _, id := range slices.Sorted(maps.Keys(want)) {
		v := want[id]
		if diff := shellDecideDiff(v, evaluateShellDecide(t, v, cache)); diff != "" {
			t.Errorf("%s: %s", id, diff)
		}
	}
	if err := checkShellProviderCells(want, loadShellDecide(t)); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d provider cells match the source matrix, the 132 of the corpus among them", len(want))
}

func TestShellDecideProviderMatrixNegativeControl(t *testing.T) {
	want, vectors := shellProviderCells(t), loadShellDecide(t)
	index := slices.IndexFunc(vectors, func(v shellDecideVector) bool { return v.ID == "DEC-G-often-smart-GHA-19" })
	if index < 0 {
		t.Fatal("missing negative-control target")
	}
	for name, alter := range map[string]func(v *shellDecideVector){
		"command":  func(v *shellDecideVector) { v.Cmd = "gh run view 1" },
		"decision": func(v *shellDecideVector) { v.Decision = "auto" },
		"policy":   func(v *shellDecideVector) { v.Policy = "legacy-often-auto" },
		"rule":     func(v *shellDecideVector) { v.Rule = "default/shell.read" },
		"scope":    func(v *shellDecideVector) { v.Scope = "SA" },
		"unknown":  func(v *shellDecideVector) { v.ID = "DEC-G-often-smart-GHA-99" },
		"repeated": func(v *shellDecideVector) { *v = vectors[index+1] },
	} {
		broken := slices.Clone(vectors)
		alter(&broken[index])
		if checkShellProviderCells(want, broken) == nil {
			t.Errorf("%s: altered cell passed the source check", name)
		}
	}
	if checkShellProviderCells(want, slices.Delete(slices.Clone(vectors), index, index+1)) == nil {
		t.Error("missing cell passed the source check")
	}
}

// shellProviderCells applies the source matrix to every GitHub and Azure
// classification vector, keyed by the id of the generated cell.
func shellProviderCells(t *testing.T) map[string]shellDecideVector {
	t.Helper()
	matrix, err := shellSourceCells(string(readFile(t, "../../testdata/conformance/shell-source-matrix.md")))
	if err != nil {
		t.Fatal(err)
	}
	f, err := conformance.Load(os.DirFS(conformanceDir), "shell-class.jsonl", conformance.Placeholders{Home: "/home/u", Workspace: "/work/repo"})
	if err != nil {
		t.Fatal(err)
	}
	cells, sources := map[string]shellDecideVector{}, map[string]int{}
	for _, line := range f.Vectors {
		provider, _, _ := strings.Cut(line.ID, "-")
		if provider != "GHA" && provider != "AZP" {
			continue
		}
		sources[provider]++
		var c struct{ Cmd, Scope, Class string }
		if err := line.Decode(&c); err != nil {
			t.Fatal(err)
		}
		for _, level := range []string{"analysis", "often", "rare", "full"} {
			for _, mode := range []string{"ask", "smart", "auto"} {
				cell, ok := matrix["DEC-M-"+level+"-"+mode+"-"+c.Class]
				if !ok {
					t.Fatalf("%s: class %q is not in the source matrix", line.ID, c.Class)
				}
				id := "DEC-G-" + level + "-" + mode + "-" + line.ID
				cells[id] = shellDecideVector{ID: id, Scope: c.Scope, Policy: "legacy-" + level + "-" + mode, Mode: ModeEnforce, Session: "interactive", Cmd: c.Cmd, Decision: cell[1], Rule: "default/shell." + c.Class}
			}
		}
	}
	if sources["GHA"] != 35 || sources["AZP"] != 19 || len(cells) != 12*(35+19) {
		t.Fatalf("got %d cells of the provider vectors %v, want 35 GitHub and 19 Azure", len(cells), sources)
	}
	return cells
}

// checkShellProviderCells checks the generated cells of the corpus against the source:
// six GitHub and five Azure commands, each with its twelve cells.
func checkShellProviderCells(want map[string]shellDecideVector, vectors []shellDecideVector) error {
	seen, commands := map[string]bool{}, map[string]int{}
	for _, v := range vectors {
		if !strings.HasPrefix(v.ID, "DEC-G-") {
			continue
		}
		expected, ok := want[v.ID]
		if !ok || seen[v.ID] {
			return fmt.Errorf("unknown or duplicate provider cell %s", v.ID)
		}
		seen[v.ID] = true
		v.Origin, v.Status, v.Why = "", "", "" // provenance is not an oracle for behaviour
		if !reflect.DeepEqual(v, expected) {
			return fmt.Errorf("%s source mismatch: want %+v, got %+v", v.ID, expected, v)
		}
		commands[strings.Join(strings.Split(v.ID, "-")[4:], "-")]++
	}
	providers := map[string]int{}
	for source, n := range commands {
		if n != 12 {
			return fmt.Errorf("%s has %d cells, want 12", source, n)
		}
		providers[source[:3]]++
	}
	if providers["GHA"] != 6 || providers["AZP"] != 5 {
		return fmt.Errorf("got provider commands %v, want six GitHub and five Azure", providers)
	}
	return nil
}

func checkShellSourceMatrix(source string, vectors []shellDecideVector) error {
	want, err := shellSourceCells(source)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, v := range vectors {
		if !strings.HasPrefix(v.ID, "DEC-M-") {
			continue
		}
		expected, ok := want[v.ID]
		if !ok || seen[v.ID] {
			return fmt.Errorf("unknown or duplicate matrix cell %s", v.ID)
		}
		actual := [7]string{v.Cmd, v.Decision, v.Scope, v.Policy, v.Rule, string(v.Mode), v.Session}
		if actual != expected || v.Native != nil {
			return fmt.Errorf("%s source mismatch: want %q, got %q (native=%v)", v.ID, expected, actual, v.Native != nil)
		}
		seen[v.ID] = true
	}
	if len(seen) != 60 {
		return fmt.Errorf("corpus matrix has %d cells, want 60", len(seen))
	}
	return nil
}

// shellSourceCells parses the 60 cells of the source matrix, keyed by vector id.
func shellSourceCells(source string) (map[string][7]string, error) {
	_, section, ok := strings.Cut(source, "Decision matrix (A = allow, Q = ask, R = refuse), from `commands.test.ts`, scope `SA`:")
	if !ok {
		return nil, fmt.Errorf("source decision matrix missing")
	}
	table, commands, ok := strings.Cut(section, "Commands used for the five columns: ")
	if !ok {
		return nil, fmt.Errorf("source matrix commands missing")
	}
	commands, _, _ = strings.Cut(commands, "\n\n")
	quoted := strings.Split(commands, "`")
	if len(quoted) != 11 {
		return nil, fmt.Errorf("source must name five matrix commands")
	}
	classes := []string{"read", "local", "unknown", "publish", "outbound"}
	// Each tuple contains only the fields bound by the legacy source; provenance
	// prose is not an oracle for behaviour. A/Q/R map to the v2 decision names.
	want := map[string][7]string{}
	decisions := map[string]string{"A": "auto", "Q": "ask", "R": "blocked"}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Level |") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) != 9 {
			return nil, fmt.Errorf("source matrix row must have seven columns")
		}
		for i := range cols {
			cols[i] = strings.TrimSpace(cols[i])
		}
		if !slices.Contains([]string{"analysis", "often", "rare, full"}, cols[1]) || !slices.Contains([]string{"ask", "smart", "auto"}, cols[2]) {
			return nil, fmt.Errorf("unknown source matrix level or mode")
		}
		for _, level := range strings.Split(cols[1], ", ") {
			for i, class := range classes {
				decision, ok := decisions[cols[i+3]]
				if !ok {
					return nil, fmt.Errorf("unknown source matrix decision")
				}
				id := "DEC-M-" + level + "-" + cols[2] + "-" + class
				if _, duplicate := want[id]; duplicate {
					return nil, fmt.Errorf("duplicate source matrix cell %s", id)
				}
				want[id] = [7]string{quoted[2*i+1], decision, "SA", "legacy-" + level + "-" + cols[2], "default/shell." + class, "enforce", "interactive"}
			}
		}
	}
	if len(want) != 60 {
		return nil, fmt.Errorf("source matrix has %d cells, want 60", len(want))
	}
	return want, nil
}

func TestShellDecideLiteralPaths(t *testing.T) {
	v := shellDecideVector{Policy: "baseline", Mode: ModeEnforce, Session: "interactive", Scope: "ST"}
	compiled := compileShellDecide(t, v)
	for _, path := range []string{"/etc/hosts", "/tmp/r.json", "/private/tmp/r.json", "/var/tmp-root/agent-abc/ACME-c_1/q.json"} {
		t.Run(path, func(t *testing.T) {
			shell := v
			shell.Cmd = "cat " + path
			if got := shellDecideSubject(t, shell, compiled).Action.Shell.Command; got != shell.Cmd {
				t.Errorf("want literal command %q, got %q", shell.Cmd, got)
			}
			native := v
			native.Native = &shellNative{Tool: "Write", Input: map[string]any{"file_path": path, "content": ""}}
			a := shellDecideSubject(t, native, compiled).Action
			want, info := action.NormalisePath(path, compiled.device.Paths)
			if info.Unresolved || len(a.Paths) != 1 || a.Paths[0].Path != want {
				t.Errorf("want literal path normalised to %q, got %#v", want, a.Paths)
			}
		})
	}
}

func shellDecideDiff(v shellDecideVector, rec schema.Decision) string {
	want := []any{v.Decision, string(v.Mode), v.Mode == ModeEnforce || v.Decision == "auto", v.Session}
	got := []any{rec.Decision, rec.Mode, rec.Enforced, rec.SessionMode}
	if v.Rule != "" {
		want = append(want, v.Rule)
		got = append(got, rec.RuleID)
	}
	if !reflect.DeepEqual(want, got) {
		return fmt.Sprintf("decision record: want %#v, got %#v", want, got)
	}
	return ""
}

func TestShellDecideEvaluatorFault(t *testing.T) {
	rec := Evaluate(Subject{Action: &action.Action{Kind: "shell", Session: schema.Session{Mode: "unattended"}}}, nil)
	if diff := shellDecideDiff(shellDecideVector{Decision: "blocked", Mode: ModeEnforce, Session: "unattended", Rule: "default/other"}, rec); diff != "" {
		t.Fatal(diff)
	}
	// Without a compiled policy there is no hash to carry; rule and reason remain.
	if err := decisionFieldsErr(rec, false); err != nil {
		t.Fatal(err)
	}
}

// Kept broken expectations prove that the comparison detects decisions, fixed rules,
// mode and enforcement regressions. These inputs are never used as policy data.
func TestShellDecideNegativeControl(t *testing.T) {
	v := shellDecideVector{Decision: "ask", Rule: "default/shell.publish", Mode: ModeObserve, Session: "interactive"}
	good := schema.Decision{Decision: "ask", RuleID: v.Rule, Mode: "observe", SessionMode: v.Session}
	if diff := shellDecideDiff(v, good); diff != "" {
		t.Fatal(diff)
	}
	for _, field := range []string{"decision", "rule", "mode", "enforced", "session"} {
		t.Run(field, func(t *testing.T) {
			broken := good
			switch field {
			case "decision":
				broken.Decision = "auto"
			case "rule":
				broken.RuleID = "wrong"
			case "mode":
				broken.Mode = "enforce"
			case "enforced":
				broken.Enforced = true
			case "session":
				broken.SessionMode = "unattended"
			}
			if shellDecideDiff(v, broken) == "" {
				t.Fatal("broken record passed")
			}
		})
	}
}

// The legacy policies are test-only data, expressed as shell defaults rather than
// branches in the evaluator. Rows are literal transcriptions of the earlier classifier's decision matrix.
func legacyShellDoc(t *testing.T, name string) (*Document, []byte) {
	t.Helper()
	parts := strings.Split(name, "-")
	if len(parts) != 3 {
		t.Fatal("invalid legacy policy name")
	}
	rows := map[string][3]string{
		"analysis": {"BBBBB", "ABBBB", "ABBBB"},
		"often":    {"QQQQB", "AQQQB", "AAAAB"},
		"rare":     {"QQQQB", "AAQQB", "AAAAB"},
		"full":     {"QQQQB", "AAQQB", "AAAAB"},
	}
	modes := []string{"ask", "smart", "auto"}
	row, ok := rows[parts[1]]
	m := slices.Index(modes, parts[2])
	if !ok || m < 0 {
		t.Fatal("unknown legacy policy")
	}
	d := map[byte]string{'A': "auto", 'Q': "ask", 'B': "blocked"}
	r := row[m]
	raw := fmt.Sprintf("version: 1\nname: %s\nmode: enforce\ndefaults:\n  shell: {read: %s, local: %s, unknown: %s, publish: %s, outbound: %s}\n", name, d[r[0]], d[r[1]], d[r[2]], d[r[3]], d[r[4]])
	doc, err := Parse([]byte(raw), Options{File: name, Layer: LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	return doc, []byte(raw)
}

// Map only fixture workspace/home roots away from host checkouts. System and
// temporary paths retain their literal meaning. All probes are metadata only;
// commands and native inputs are never executed.
func shellDecidePaths(s string) string {
	return strings.NewReplacer("/work/repo", "/nonexistent/decide/work", "/home/u", "/nonexistent/decide/home", "/notes/client", "/nonexistent/decide/notes").Replace(s)
}

type shellDecideCompiled struct {
	policy *Policy
	table  *classify.Table
	device Sets
}

func compileShellDecide(t *testing.T, v shellDecideVector) shellDecideCompiled {
	t.Helper()
	var doc *Document
	var text []byte
	if strings.HasPrefix(v.Policy, "legacy-") {
		doc, text = legacyShellDoc(t, v.Policy)
	} else {
		if !slices.Contains([]string{"baseline", "strict", "unattended"}, v.Policy) {
			t.Fatal("unknown template")
		}
		var err error
		text = readFile(t, "../../policies/"+v.Policy+".yaml")
		doc, err = Parse(text, Options{File: v.Policy, Layer: LayerUser})
		if err != nil {
			t.Fatal(err)
		}
	}
	doc.Mode = v.Mode
	builtinText := readFile(t, builtinFile)
	builtin, err := Parse(builtinText, Options{File: "builtin", Layer: LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	e := Merge([]Source{{Doc: builtin}, {Doc: doc}}, MergeOptions{RepoTrusted: true})
	ctx := action.PathContext{OS: "linux", Home: shellDecidePaths("/home/u")}
	roots := []string{shellDecidePaths("/work/repo")}
	scopes, err := action.NewScopes(ctx, roots, syntheticGuard())
	if err != nil {
		t.Fatal(err)
	}
	device := Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots}
	// Compile and Bind as the device does, so every record carries its policy_hash
	// (FR-3.8). The overridden mode is part of the hash input through HashLayer (C.6).
	digests := map[string]string{"builtin": Digest(builtinText), doc.File: Digest(text)}
	c, err := Compile(e, CompileOptions{Downgrades: BuiltinDowngrades, Engine: Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests, CompiledAt: "2026-11-26T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind(device); err != nil {
		t.Fatal(err)
	}
	p := c.policy
	table, err := c.ClassifyTable()
	if err != nil {
		t.Fatal(err)
	}
	return shellDecideCompiled{policy: p, table: table, device: device}
}

func evaluateShellDecide(t *testing.T, v shellDecideVector, cache map[string]shellDecideCompiled) schema.Decision {
	t.Helper()
	key := v.Policy + "/" + string(v.Mode)
	compiled, ok := cache[key]
	if !ok {
		compiled = compileShellDecide(t, v)
		cache[key] = compiled
	}
	return Evaluate(shellDecideSubject(t, v, compiled), compiled.policy)
}

func shellDecideSubject(t *testing.T, v shellDecideVector, compiled shellDecideCompiled) Subject {
	t.Helper()
	table, device := compiled.table, compiled.device
	ctx, roots, scopes := device.Paths, device.WorkspaceRoots, device.Builtin
	if r := action.RepoIdentity(roots[0]); r.Remote != action.RemoteNone {
		t.Fatal("synthetic workspace is inside a host repository")
	}
	tool, input := "Bash", map[string]any{"command": shellDecidePaths(v.Cmd)}
	if v.Native != nil {
		tool = v.Native.Tool
		input = v.Native.Input
	}
	payload, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "cwd": roots[0]})
	if err != nil {
		t.Fatal(err)
	}
	a, err := action.Normalise("claude-code", "PreToolUse", payload, action.Env{OS: "linux", Home: ctx.Home, Mode: v.Session, ModeSource: "env_explicit", Time: &schema.ActionTime{Local: "2026-11-26T12:00:00", Weekday: "thu"}})
	if err != nil {
		t.Fatal(err)
	}
	s := Subject{Action: &a}
	if a.Shell != nil {
		// The normaliser supplies the native action; the classifier supplies the full
		// class, paths and tags, including the legacy writable/read-only scope.
		var data struct {
			Scopes map[string]struct {
				Roots, Writable, ReadOnly, Exclude []string
				Home                               string
			}
		}
		if err := json.Unmarshal(readFile(t, conformanceDir+"/scopes.json"), &data); err != nil {
			t.Fatal(err)
		}
		sc, ok := data.Scopes[v.Scope]
		if !ok {
			t.Fatal("unknown scope")
		}
		mapped := func(xs []string) []string {
			out := make([]string, len(xs))
			for i, x := range xs {
				out[i] = shellDecidePaths(x)
			}
			return out
		}
		c := classify.Classify(a.Shell.Command, classify.Scope{Roots: mapped(sc.Roots), Writable: mapped(sc.Writable), ReadOnly: mapped(sc.ReadOnly), Exclude: mapped(sc.Exclude), Home: ctx.Home, Cwd: a.CWD, InScope: scopes.InScope}, table)
		a.Shell = &schema.ActionShell{Command: a.Shell.Command, Dialect: c.Dialect, Class: string(c.Class), Tags: c.Tags, Programs: c.Programs, ParseError: c.ParseError}
		a.Paths = nil
		a.PathsUnresolved = c.ParseError != ""
		s.Args, s.Written, _ = segmentArgs(a.Shell.Command, c.Segments, table, classify.GitInfo{})
		for _, r := range c.Segments {
			seg := schema.Segment{Program: r.Program, Subcommand: r.Subcommand, Class: string(r.Class), Tags: r.Tags, CWD: r.Cwd, Rule: r.Rule}
			for _, ref := range r.Paths {
				if ref.Path == "" {
					a.PathsUnresolved = true
					continue
				}
				exists := ref.Exists
				seg.Paths = append(seg.Paths, schema.PathRef{Path: ref.Path, Op: ref.Op, Source: ref.Source, Exists: &exists})
			}
			a.Paths = append(a.Paths, seg.Paths...)
			a.Shell.Segments = append(a.Shell.Segments, seg)
		}
	}
	if a.Fingerprint, err = action.Fingerprint(a); err != nil {
		t.Fatal(err)
	}
	return s
}

// generateShellDecide is the committed generator. It never calls Evaluate. The 69
// imported and 132 generated expectations follow from the decision matrix of the
// earlier classifier; the SD decision and rule arrays below are hand-written and were
// corrected against the classification table and rule order, so they are not independent
// of current behaviour. TestShellDecideSDOracles checks them against the template,
// built-in and default documents, the template tests and Example 1's table.
// Regenerate: tools/go test ./pkg/policy -run '^TestShellDecideReproduce$' -args shell-decide-write
// Ordinary runs compare the entire file byte for byte and never write it.
func generateShellDecide(t *testing.T) []byte {
	t.Helper()
	var vectors []shellDecideVector
	addMatrix := func(prefix, source, scope, cmd, class string) {
		for _, level := range []string{"analysis", "often", "rare", "full"} {
			for _, mode := range []string{"ask", "smart", "auto"} {
				decision := "blocked"
				switch {
				case class == "outbound":
				case level == "analysis":
					if class == "read" && mode != "ask" {
						decision = "auto"
					}
				case mode == "ask":
					decision = "ask"
				case mode == "auto":
					decision = "auto"
				case class == "read" || class == "local" && level != "often":
					decision = "auto"
				default:
					decision = "ask"
				}
				vectors = append(vectors, shellDecideVector{ID: prefix + level + "-" + mode + "-" + source, Origin: "v1", Status: "kept", Scope: scope, Policy: "legacy-" + level + "-" + mode, Mode: ModeEnforce, Session: "interactive", Cmd: cmd, Decision: decision, Rule: "default/shell." + class, Why: "decision matrix of the earlier classifier; source " + source})
			}
		}
	}
	for _, c := range []struct{ class, cmd string }{
		{"read", "dig +short example.com A"}, {"local", "pnpm test"}, {"unknown", "python3 script.py"}, {"publish", "git push"}, {"outbound", "gh pr comment 1 -b hi"},
	} {
		addMatrix("DEC-M-", c.class, "SA", c.cmd, c.class)
	}
	for i, c := range []struct{ scope, level, mode, cmd, decision, class string }{
		{"ST", "full", "ask", "curl -X POST https://slack.com/api/chat.postMessage -d text=hi > /tmp/r.json", "blocked", "outbound"},
		{"ST", "full", "smart", "curl -X POST https://slack.com/api/chat.postMessage -d text=hi > /tmp/r.json", "blocked", "outbound"},
		{"ST", "full", "auto", "curl -X POST https://slack.com/api/chat.postMessage -d text=hi > /tmp/r.json", "blocked", "outbound"},
		{"ST", "full", "smart", "curl -X POST https://api.example.com/x -d a=1 -o /tmp/r.json", "ask", "publish"},
		{"ST", "rare", "smart", "az boards query --wiql x > /tmp/q.json", "auto", "read"},
		{"ST", "analysis", "smart", "cat /tmp/q.json", "auto", "read"},
		{"ST-analysis", "analysis", "smart", "git log > /tmp/q.json", "blocked", "local"},
		{"ST-analysis", "analysis", "smart", "git log > /var/tmp-root/agent-abc/ACME-c_1/q.json", "auto", "read"},
		{"ST", "full", "ask", "cat /tmp/out.json", "ask", "read"},
	} {
		v := shellDecideVector{ID: fmt.Sprintf("DEC-%d", 61+i), Origin: "v1", Status: "kept", Scope: c.scope, Policy: "legacy-" + c.level + "-" + c.mode, Mode: ModeEnforce, Session: "interactive", Cmd: c.cmd, Decision: c.decision, Rule: "default/shell." + c.class, Why: "imported from the earlier classifier"}
		if v.ID == "DEC-68" {
			v.Status = "changed_form"
			v.Why += "; installation-specific directory neutralised to match scopes.json; same decision"
		}
		vectors = append(vectors, v)
	}
	// The source gives counts, not the eleven original matrix commands. Select named
	// classification vectors spanning reads, scratch writes, unknown, publish and outbound.
	// Fix their source ids and classes rather than choosing commands by map order.
	// TestShellDecideProviderMatrix applies the matrix to all the other vectors as well.
	f, err := conformance.Load(os.DirFS(conformanceDir), "shell-class.jsonl", conformance.Placeholders{Home: "/home/u", Workspace: "/work/repo"})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct{ id, class string }{
		{"GHA-01", "read"},
		{"GHA-03", "read"},
		{"GHA-05", "read"},
		{"GHA-16", "unknown"},
		{"GHA-19", "publish"},
		{"GHA-35", "outbound"},
		{"AZP-01", "read"},
		{"AZP-06", "read"},
		{"AZP-08", "unknown"},
		{"AZP-13", "publish"},
		{"AZP-17", "outbound"},
	} {
		found := false
		for _, line := range f.Vectors {
			if line.ID == source.id {
				var c struct{ Cmd, Scope, Class string }
				if err := line.Decode(&c); err != nil {
					t.Fatal(err)
				}
				if c.Class != source.class {
					t.Fatalf("%s source class changed", source.id)
				}
				addMatrix("DEC-G-", source.id, c.Scope, c.Cmd, source.class)
				found = true
			}
		}
		if !found {
			t.Fatalf("missing source %s", source.id)
		}
	}
	// Every real action row of Examples 1 and 3 under each shipped template. The
	// example policies and the shipped unattended template intentionally differ:
	// the latter has no release-script exception. Frozen installs carry
	// class local without install/network tags; pnpm add carries both tags and
	// un-no-network wins by its more specific condition set (A.5.3).
	decisions := map[string][]string{
		"baseline":   {"auto", "auto", "ask", "blocked", "blocked", "blocked", "blocked", "auto", "ask", "ask", "ask", "blocked", "auto", "blocked", "auto", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "ask"},
		"strict":     {"auto", "ask", "ask", "blocked", "blocked", "blocked", "blocked", "ask", "ask", "ask", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "ask"},
		"unattended": {"auto", "auto", "ask", "blocked", "blocked", "blocked", "ask", "auto", "auto", "ask", "ask", "blocked", "auto", "blocked", "auto", "blocked", "blocked", "blocked", "blocked", "blocked", "blocked", "ask"},
	}
	rules := map[string][]string{
		"baseline":   {"default/shell.read", "default/shell.local", "default/shell.publish", "default/shell.outbound", "builtin/secrets-read", "builtin/secrets-read", "user/no-destructive-outside-workspace", "default/shell.local", "user/installs-ask", "default/shell.unknown", "default/mcp.unlisted", "default/shell.outbound", "default/shell.local", "user/installs-ask", "default/shell.local", "user/installs-ask", "default/shell.publish", "default/shell.unknown", "default/file_write.elsewhere", "default/shell.unknown", "default/shell.unknown", "default/shell.publish"},
		"unattended": {"default/shell.read", "default/shell.local", "user/publish-ask", "default/shell.outbound", "builtin/secrets-read", "builtin/secrets-read", "default/shell.unknown", "default/shell.local", "default/shell.local", "default/shell.unknown", "default/mcp.unlisted", "default/shell.outbound", "default/shell.local", "user/un-no-network", "default/shell.local", "user/un-no-network", "user/publish-ask", "user/un-no-privilege", "user/un-writes-in-write-roots", "default/shell.unknown", "default/shell.unknown", "user/publish-ask"},
	}
	rules["strict"] = rules["baseline"]
	examples := readExampleVectors(t)
	for _, name := range []string{"baseline", "strict", "unattended"} {
		n := 0
		for _, e := range examples {
			if e.Example != 1 && e.Example != 3 || e.Example == 3 && e.Row == 10 {
				continue
			}
			v := shellDecideVector{ID: fmt.Sprintf("SD-E%02d-R%02d-%s", e.Example, e.Row, name), Origin: "new", Scope: "SX", Policy: name, Mode: ModeEnforce, Session: e.Session, Cmd: e.Action.Shell, Decision: decisions[name][n], Rule: rules[name][n], Why: fmt.Sprintf("guard-policy-requirements Example %d row %d under %s; the evaluator fault is excluded", e.Example, e.Row, name)}
			if e.Example == 1 && e.Row == 12 {
				v.Mode = ModeObserve
			}
			if e.Action.Read != "" {
				v.Native = &shellNative{Tool: "Read", Input: map[string]any{"file_path": e.Action.Read}}
			}
			if e.Action.Write != "" {
				v.Native = &shellNative{Tool: "Write", Input: map[string]any{"file_path": e.Action.Write, "content": ""}}
			}
			if e.Action.MCP != "" {
				server, tool, _ := strings.Cut(e.Action.MCP, ".")
				v.Native = &shellNative{Tool: "mcp__" + server + "__" + tool, Input: map[string]any{}}
			}
			vectors = append(vectors, v)
			n++
		}
		if n != 22 {
			t.Fatalf("%s: got %d example actions, want 22", name, n)
		}
	}
	// The built-in rule on the device key service (guard-runtime §14.2, §10.2).
	const kcRule, kcWhy = "builtin/guard-keychain", "guard-runtime.md §14.2"
	for i, c := range []struct{ policy, session, cmd, decision, rule, why string }{
		{"baseline", "interactive", "security find-generic-password -s com.secruna.device", "blocked", kcRule, kcWhy + " and §10.2: a security segment naming the device key service is blocked by the built-in layer"},
		{"baseline", "interactive", "/usr/bin/security find-generic-password -a pending -s com.secruna.device -w", "blocked", kcRule, kcWhy + ": any path to the security program, any account, the password printed"},
		{"strict", "interactive", "security delete-generic-password -s com.secruna.device -a pending", "blocked", kcRule, kcWhy + ": any security segment naming the service, not only reads"},
		{"unattended", "unattended", "security find-generic-password -s com.secruna.device -w", "blocked", kcRule, kcWhy + ": the final built-in rule decides before the template's credential rule"},
		{"baseline", "interactive", "security find-generic-password -s com.example.other -w", "ask", "default/shell.unknown", kcWhy + ": another service is not matched by the built-in rule; the security.secret entry is class unknown"},
	} {
		vectors = append(vectors, shellDecideVector{ID: fmt.Sprintf("SD-KC-%02d-%s", i+1, c.policy), Origin: "new", Scope: "SX", Policy: c.policy, Mode: ModeEnforce, Session: c.session, Cmd: c.cmd, Decision: c.decision, Rule: c.rule, Why: c.why})
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	header := map[string]any{"provenance": map[string]any{"origin": "earlier classifier: 69 imports and 132 matrix cells; guard-classification §9.2-§9.3; guard-policy-requirements Examples 1 and 3; generator: pkg/policy/shell_decide_test.go", "date": "2026-11-26", "reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}
	if err := enc.Encode(header); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func TestShellDecideReproduce(t *testing.T) {
	want := generateShellDecide(t)
	if slices.Equal(flag.Args(), []string{"shell-decide-write"}) {
		if err := os.WriteFile(shellDecideFile, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(readFile(t, shellDecideFile), want) {
		t.Fatal("shell-decide.jsonl differs from the committed generator")
	}
	t.Log("272 vectors reproduced byte for byte (69 imported, 132 generated, 71 SD)")
}
