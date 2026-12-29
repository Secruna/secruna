// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"errors"
	"flag"
	"runtime/metrics"
	"slices"
	"strings"
	"testing"
	"time"
)

// launchFunc is the signature of LaunchID, so that the negative control can hand the checks a
// deliberately broken implementation.
type launchFunc func(Entry, Context) (Launch, error)

// FuzzMCPID feeds random entries to LaunchID (scan-engine §8.2, §8.4). Properties: no panic;
// an error is ErrInvalidEntry with a zero Launch (fail closed); a success is an sl1 identity; and
// permuting or repeating the environment and header names, or changing the ASCII case of the
// header names, gives the identical identity and canonical bytes.
// In a fuzz run LaunchID also returns within one second and leaves the heap below 300 MB.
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
		if msg := boundedLaunchProblem(e, c); msg != "" {
			t.Fatal(msg)
		}
		rng := newPermuter(seed, 2026)
		if msg := nameMismatch(LaunchID, e, c, rng); msg != "" {
			t.Fatal(msg)
		}
	})
}

// boundedLaunchProblem is launchProblem of LaunchID and, in a fuzz run only, the bounds of the
// parser fuzz targets. A run of the seeds as a unit test reads no clock. The shared bounds of the
// scan targets are not used, because pkg/* imports nothing of the tools.
func boundedLaunchProblem(e Entry, c Context) string {
	if f := flag.Lookup("test.fuzz"); f == nil || f.Value.String() == "" {
		return launchProblem(LaunchID, e, c)
	}
	done := make(chan string, 1)
	go func() { done <- launchProblem(LaunchID, e, c) }()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	select {
	case msg := <-done:
		heap := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		metrics.Read(heap)
		if v := heap[0].Value; v.Kind() != metrics.KindUint64 || v.Uint64() > 300<<20 {
			return "the heap is above 300 MB or cannot be read"
		}
		return msg
	case <-deadline.C:
		return "LaunchID did not return within one second"
	}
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

// nameMismatch returns "" when id gives the same outcome for e and for e with its environment and
// header names shuffled by rng, with one of them repeated, and with the ASCII case of its header
// names swapped; otherwise it describes the difference.
func nameMismatch(id launchFunc, e Entry, c Context, rng *permuter) string {
	permuted, repeated, recased := e, e, e
	permuted.EnvKeys, permuted.HeaderKeys = shuffled(rng, e.EnvKeys), shuffled(rng, e.HeaderKeys)
	repeated.EnvKeys, repeated.HeaderKeys = withRepeat(rng, e.EnvKeys), withRepeat(rng, e.HeaderKeys)
	recased.HeaderKeys = make([]string, 0, len(e.HeaderKeys))
	for _, k := range e.HeaderKeys {
		recased.HeaderKeys = append(recased.HeaderKeys, swapCase(k))
	}
	base, errBase := id(e, c)
	for _, v := range []struct {
		name  string
		entry Entry
	}{{"permuted", permuted}, {"repeated", repeated}, {"re-cased", recased}} {
		got, errGot := id(v.entry, c)
		switch {
		case (errBase == nil) != (errGot == nil):
			return v.name + " names changed success into failure or back"
		case errBase == nil && (got.ID != base.ID || string(got.Canonical) != string(base.Canonical)):
			return v.name + " names: id " + got.ID + ", want " + base.ID
		}
	}
	return ""
}

// withRepeat returns names with one of them appended again. A list at the length limit is
// returned as it is, because one name more would make the entry invalid.
func withRepeat(rng *permuter, names []string) []string {
	if len(names) == 0 || len(names) >= maxArgs {
		return names
	}
	return append(slices.Clone(names), names[rng.next()%uint64(len(names))])
}

// swapCase swaps the case of the ASCII letters only, because sl1 lower-cases no other letter. It
// works on bytes, so that a string that is not valid UTF-8 stays invalid.
func swapCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// TestNegativeControlNames is the test of the fuzz check: an implementation that hashes the
// names in the order given (the sort of step 7 removed), keeps repeated names or keeps the case
// of header names must be caught, each by the check that is meant for it.
func TestNegativeControlNames(t *testing.T) {
	t.Parallel()
	hashing := func(names func(Entry) []string) launchFunc {
		return func(e Entry, c Context) (Launch, error) {
			l, err := LaunchID(e, c)
			if err != nil {
				return l, err
			}
			l.ID += strings.Join(names(e), ",")
			return l, nil
		}
	}
	env := Entry{Transport: "stdio", Command: "npx", Args: []string{"@acme/docs-mcp@1.4.2"}, EnvKeys: []string{"A", "B", "C", "D"}}
	header := Entry{Transport: "http", URL: "https://mcp.example.com/mcp", HeaderKeys: []string{"accept", "Authorization", "x-team", "x-trace"}}
	for _, tc := range []struct {
		name, want string
		entry      Entry
		broken     launchFunc
	}{
		{"environment order", "permuted", env, hashing(func(e Entry) []string { return e.EnvKeys })},
		{"header order", "permuted", header, hashing(func(e Entry) []string { return e.HeaderKeys })},
		{"repeated environment name", "repeated", env, hashing(func(e Entry) []string { return slices.Sorted(slices.Values(e.EnvKeys)) })},
		{"repeated header name", "repeated", header, hashing(func(e Entry) []string { return slices.Sorted(slices.Values(e.HeaderKeys)) })},
		{"header case", "re-cased", header, hashing(func(e Entry) []string { return sortedKeys(e.HeaderKeys, nil) })},
	} {
		if msg := nameMismatch(LaunchID, tc.entry, Context{}, newPermuter(1, 1)); msg != "" {
			t.Fatalf("%s: the real implementation fails: %s", tc.name, msg)
		}
		caught := slices.ContainsFunc([]uint64{1, 2, 3, 4, 5, 6, 7, 8}, func(seed uint64) bool {
			return strings.HasPrefix(nameMismatch(tc.broken, tc.entry, Context{}, newPermuter(seed, 2026)), tc.want+" names")
		})
		if !caught {
			t.Errorf("%s: the broken implementation was not caught", tc.name)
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
