// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// launchFunc is the signature of LaunchID, so that the negative control can hand the checks a
// deliberately broken implementation.
type launchFunc func(Entry, Context) (Launch, error)

// FuzzMCPID feeds random entries to LaunchID (scan-engine §8.2, §8.4). Properties: no panic;
// an error is ErrInvalidEntry with a zero Launch (fail closed); a success is an sl1 identity; and
// permuting the environment and header names gives the identical identity and canonical bytes.
// Lists are fuzzed as newline-separated strings. The seed corpus is every launch_id vector.
func FuzzMCPID(f *testing.F) {
	for _, v := range loadVectors(f).LaunchID {
		e, c := v.entry()
		f.Add(e.Transport, e.Command, strings.Join(e.Args, "\n"), strings.Join(e.EnvKeys, "\n"),
			e.URL, strings.Join(e.HeaderKeys, "\n"), e.Cwd, c.Home, c.Workspace, uint64(len(v.ID)))
	}
	f.Fuzz(func(t *testing.T, tr, cmd, args, env, url, headers, cwd, home, ws string, seed uint64) {
		e := Entry{
			Transport: tr, Command: cmd, Args: split(args), EnvKeys: split(env),
			URL: url, HeaderKeys: split(headers), Cwd: cwd,
		}
		c := Context{Home: home, Workspace: ws}
		if msg := launchProblem(LaunchID, e, c); msg != "" {
			t.Fatal(msg)
		}
		rng := newPermuter(seed, 2026)
		if msg := permutationMismatch(LaunchID, e, c, rng); msg != "" {
			t.Fatal(msg)
		}
	})
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// launchProblem returns "" when the result of id for (e, c) has the shape of §8.2: an sl1
// identity on success, ErrInvalidEntry and a zero Launch on failure.
func launchProblem(id launchFunc, e Entry, c Context) string {
	l, err := id(e, c)
	if err != nil {
		if !errors.Is(err, ErrInvalidEntry) {
			return "error does not wrap ErrInvalidEntry: " + err.Error()
		}
		if l.ID != "" || l.Canonical != nil || l.Pinned != nil || l.Package != "" {
			return "failed entry still carries an identity (fail open)"
		}
		return ""
	}
	if !strings.HasPrefix(l.ID, "sl1:") || len(l.ID) != len("sl1:")+26 || len(l.Canonical) == 0 {
		return "identity " + l.ID + " is not an sl1 identity with canonical bytes"
	}
	return ""
}

// permutationMismatch returns "" when id gives the same outcome for e and for e with its
// environment and header names shuffled by rng; otherwise it describes the difference.
func permutationMismatch(id launchFunc, e Entry, c Context, rng *permuter) string {
	base, errBase := id(e, c)
	p := e
	p.EnvKeys = shuffled(rng, e.EnvKeys)
	p.HeaderKeys = shuffled(rng, e.HeaderKeys)
	got, errGot := id(p, c)
	switch {
	case (errBase == nil) != (errGot == nil):
		return "permuting the names changed success into failure or back"
	case errBase != nil:
		return ""
	case got.ID != base.ID || string(got.Canonical) != string(base.Canonical):
		return "permuted names: id " + got.ID + ", want " + base.ID
	}
	return ""
}

// TestNegativeControlPermutation is the test of the fuzz check: an implementation that hashes
// the names in the order given (the sort of step 7 removed) must be caught.
func TestNegativeControlPermutation(t *testing.T) {
	t.Parallel()
	orderDependent := func(e Entry, c Context) (Launch, error) {
		l, err := LaunchID(e, c)
		if err != nil {
			return l, err
		}
		l.ID += strings.Join(e.EnvKeys, ",") + "|" + strings.Join(e.HeaderKeys, ",")
		return l, nil
	}
	cases := []Entry{
		{Transport: "stdio", Command: "npx", Args: []string{"@acme/docs-mcp@1.4.2"}, EnvKeys: []string{"A", "B", "C", "D"}},
		{Transport: "http", URL: "https://mcp.example.com/mcp", HeaderKeys: []string{"accept", "authorization", "x-team", "x-trace"}},
	}
	for _, e := range cases {
		if msg := permutationMismatch(LaunchID, e, Context{}, newPermuter(1, 1)); msg != "" {
			t.Fatalf("the real implementation is order-dependent: %s", msg)
		}
		caught := slices.ContainsFunc([]uint64{1, 2, 3, 4, 5, 6, 7, 8}, func(seed uint64) bool {
			rng := newPermuter(seed, 2026)
			return permutationMismatch(orderDependent, e, Context{}, rng) != ""
		})
		if !caught {
			t.Errorf("the permutation check did not catch an order-dependent implementation for %+v", e)
		}
	}
	failOpen := func(e Entry, c Context) (Launch, error) {
		_, err := LaunchID(e, c)
		return Launch{ID: "sl1:00000000000000000000000000"}, err
	}
	if launchProblem(failOpen, Entry{Transport: "carrier-pigeon"}, Context{}) == "" {
		t.Error("the shape check did not catch an identity returned with an error")
	}
}
