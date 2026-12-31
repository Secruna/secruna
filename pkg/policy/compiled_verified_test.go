// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"errors"
	"regexp"
	"testing"
)

// verified loads an encoded policy as the cache does after it compared the digest of the file, bound to the
// device of the tests.
func verified(tb testing.TB, data []byte) *Compiled {
	tb.Helper()

	c, err := DecodeVerified(data)
	if err != nil {
		tb.Fatalf("DecodeVerified: %v", err)
	}

	if err := c.Bind(testDevice(tb)); err != nil {
		tb.Fatalf("Bind: %v", err)
	}

	return c
}

// TestVerifiedPolicyDecidesTheSame: Decode, which computes every member again and reads every when block, is the
// oracle of DecodeVerified, which does neither. Both give the same bytes when encoded again and the same record for
// every subject, for the example documents and for the benchmark policy.
func TestVerifiedPolicyDecidesTheSame(t *testing.T) {
	list := roundTripSubjects(t)
	stacks := exampleStacks(t)
	stacks["benchmark"] = benchPolicy(t)

	for name, e := range stacks {
		t.Run(name, func(t *testing.T) {
			data := encoded(t, compileOf(t, e))
			want, got := decoded(t, e), verified(t, data)

			if again := encoded(t, got); !bytes.Equal(again, data) || !bytes.Equal(encoded(t, want), data) {
				t.Fatal("a member of the policy differs after the load")
			}

			for i, s := range list {
				if a, b := record(t, got.Evaluate(s)), record(t, want.Evaluate(s)); !bytes.Equal(a, b) {
					t.Fatalf("subject %d: record of the verified policy:\n%s\nwant:\n%s", i, a, b)
				}
			}
		})
	}
}

// TestVerifiedLoadCompilesNoRegexp: loading and binding the policy of 200 rules compiles no regular expression.
// The first evaluation compiles those of its candidates, so the counter counts.
func TestVerifiedLoadCompilesNoRegexp(t *testing.T) {
	data := encoded(t, compileOf(t, benchPolicy(t)))
	count, compile := 0, compileRegexp
	compileRegexp = func(pattern string) (*regexp.Regexp, error) { count++; return compile(pattern) }

	defer func() { compileRegexp = compile }()

	c := verified(t, data)
	if count != 0 {
		t.Errorf("the load compiled %d regular expressions, want none before a rule is a candidate", count)
	}

	if d := c.Evaluate(benchSubjects()[0]); d.PolicyHash == "" || count == 0 {
		t.Errorf("the evaluation compiled %d regular expressions (policy_hash %q)", count, d.PolicyHash)
	}
}

// TestVerifiedReadsCandidatesOnly: a when block is read when its rule or exception is a candidate, so one that
// cannot be read changes nothing for the other actions. For an action it could match, it fails closed.
func TestVerifiedReadsCandidatesOnly(t *testing.T) {
	good := encoded(t, compileOf(t, merged(t,
		user(rules(rule("fetch", "{kind: net_fetch}", "auto"), rule("push", "{kind: shell, program: git, subcommand: push}", "auto"))+
			"defaults: {net_fetch: auto}\nexceptions:\n"+
			"  - {id: exc-00000001, relaxes: fetch, when: {kind: shell, program: npm, subcommand: publish}, then: auto, reason: One., granted_at: 2026-11-01, expires: 2026-12-31}\n"))))
	fetching, npm := subject(fetch()), command("publish", "npm", "publish")
	want := brief(verified(t, good).Evaluate(fetching))

	for name, tc := range map[string]struct {
		from, to string
		s        Subject
	}{
		"rule":        {`"subcommand":["push"]`, `"subcommand":{"a":1}`, pushMain()},
		"unknown key": {`"subcommand":["push"]`, `"subkommand":["push"]`, pushMain()},
		"exception":   {`"subcommand":["publish"]`, `"subcommand":{"a":1}`, npm},
	} {
		broken := bytes.Replace(good, []byte(tc.from), []byte(tc.to), 1)
		if bytes.Equal(broken, good) {
			t.Fatalf("%s: the when block was not found", name)
		}

		if c, err := Decode(broken); c != nil || !errors.Is(err, ErrCompiled) {
			t.Errorf("%s: Decode accepted the file: %v", name, err)
		}

		c := verified(t, broken)
		equal(t, name+": another action", brief(c.Evaluate(fetching)), want)

		for _, s := range []Subject{tc.s, in("unattended", tc.s)} {
			if d := c.Evaluate(s); d.Decision != "blocked" || !d.Enforced {
				t.Errorf("%s: %s; want blocked and enforced", name, brief(d))
			}
		}
	}
}

// TestVerifiedRefusesAbsentWhen: a rule without a when member would match every action, so the file is refused at
// once, as Decode refuses it.
func TestVerifiedRefusesAbsentWhen(t *testing.T) {
	good := encoded(t, compileOf(t, merged(t, user(rules(rule("fetch", "{kind: net_fetch}", "auto"))))))
	absent := bytes.Replace(good, []byte(`"when":{"kind":["net_fetch"]},`), nil, 1)
	if bytes.Equal(absent, good) {
		t.Fatal("the when block was not found")
	}

	for name, decode := range map[string]func([]byte) (*Compiled, error){"Decode": Decode, "DecodeVerified": DecodeVerified} {
		if c, err := decode(absent); c != nil || !errors.Is(err, ErrCompiled) {
			t.Errorf("%s accepted a rule without a when block: %v", name, err)
		}
	}
}

// TestBindIgnoresChangedLayers: Layers is what a caller shows, and some callers shorten it. The evaluation reads
// the rules as they were loaded.
func TestBindIgnoresChangedLayers(t *testing.T) {
	data := encoded(t, compileOf(t, merged(t, org(rules(rule("no-push", "{kind: shell, program: git, subcommand: push}", "blocked"))))))

	for name, decode := range map[string]func([]byte) (*Compiled, error){"Decode": Decode, "DecodeVerified": DecodeVerified} {
		c, err := decode(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		c.Layers[0].Rules = append(c.Layers[0].Rules[:0:0], CompiledRule{ID: "org/other"}, CompiledRule{ID: "org/another", Unattended: true})
		if err := c.Bind(testDevice(t)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		equal(t, name, brief(c.Evaluate(pushMain())), "blocked by org/no-push, enforced true, mode enforce")
	}
}

// TestVerifiedLoadAllocations bounds the work of a load without a clock: DecodeVerified and Bind stay under half
// of the allocations of Decode and Bind, and under maxVerifiedLoadAllocs for the bench policy. The full decode got
// cheaper on its own (about 27k allocations before, 18k after), so a ratio alone no longer tells a regression of
// the verified load (about 6.7k) from a faster full path.
func TestVerifiedLoadAllocations(t *testing.T) {
	data, device := encoded(t, compileOf(t, benchPolicy(t))), testDevice(t)
	load := func(decode func([]byte) (*Compiled, error)) float64 {
		return testing.AllocsPerRun(5, func() {
			c, err := decode(data)
			if err != nil || c.Bind(device) != nil {
				t.Fatal("the policy did not load")
			}
		})
	}

	fast, full := load(DecodeVerified), load(Decode)
	t.Logf("allocations of a load: %.0f verified, %.0f in full", fast, full)

	if fast > full/2 || fast > maxVerifiedLoadAllocs {
		t.Errorf("%.0f allocations to load a verified policy, %.0f to decode it in full; want at most half and at most %d",
			fast, full, maxVerifiedLoadAllocs)
	}
}

// maxVerifiedLoadAllocs is the allocation budget of DecodeVerified and Bind for the bench policy, with about a
// fifth of headroom over the measured load.
const maxVerifiedLoadAllocs = 8000

// TestBindSharesScopesOfLayers: the scopes and host sets of a policy are compiled once and not once per layer, and
// each layer keeps its own zone.
func TestBindSharesScopesOfLayers(t *testing.T) {
	c := decoded(t, merged(t,
		org(enforce+"scopes: {infra: [\"/srv/infra/**\"]}\nhosts: {internal: [\"*.example.com\"]}\ntime: {zone: Europe/Warsaw}\n"),
		user(rules(rule("infra-asks", "{kind: file_write, path_in: infra}", "ask"))+"time: {zone: UTC}\n")))

	first, last := c.policy.matchers[0], c.policy.matchers[len(c.policy.matchers)-1]
	if first == last || len(first.scopes["infra"]) != 1 || first.scopes["infra"][0] != last.scopes["infra"][0] {
		t.Error("two layers compiled the same scope twice")
	}

	equal(t, "zones", []string{first.zone.String(), last.zone.String()}, []string{"Europe/Warsaw", "UTC"})
}

// checkVerified is the part of FuzzDecode about DecodeVerified: it never panics, and for the bytes of a policy that
// Decode accepts it gives the records of Decode. Whatever else it accepts still evaluates to a record with a decision.
func checkVerified(t *testing.T, data []byte, device Sets, list []Subject) {
	t.Helper()

	if c, err := DecodeVerified(data); err != nil {
		if c != nil || !errors.Is(err, ErrCompiled) {
			t.Fatalf("DecodeVerified = %v, %v; want nil and ErrCompiled", c, err)
		}
	} else if c.Bind(device) == nil && c.Evaluate(pushMain()).Decision == "" {
		t.Fatal("a bound policy gave a record without a decision")
	}

	full, err := Decode(data)
	if err != nil {
		return
	}

	fast, err := DecodeVerified(encoded(t, full)) // the bytes that the cache stores
	if err != nil {
		t.Fatalf("DecodeVerified refuses what Decode accepts: %v", err)
	}

	if a, b := full.Bind(device), fast.Bind(device); a != nil || b != nil {
		if (a == nil) != (b == nil) {
			t.Fatalf("Bind: %v and %v", a, b)
		}

		return
	}

	for i, s := range list {
		if a, b := record(t, fast.Evaluate(s)), record(t, full.Evaluate(s)); !bytes.Equal(a, b) {
			t.Fatalf("subject %d: %s; want %s", i, a, b)
		}
	}
}
