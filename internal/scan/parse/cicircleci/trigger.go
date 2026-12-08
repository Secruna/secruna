// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cicircleci

import (
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// The trigger class of a job comes from what the file says about it:
//
//   - a workflow with a schedule under triggers runs only on that schedule, never for a pull request: schedule,
//     trusted;
//   - a job with a tag filter runs for pushed tags, which only a member can push: tag, trusted;
//   - a job runs for pushed branches unless its filter ignores all of them. Whether a pull request from a fork
//     starts such a pipeline (as branch pull/<number>) is a project setting, not in the file: push is Unknown,
//     unless a filter or a workflow condition names the pull/ branches (fork) or a filter cannot match them (trusted).
//
// Conditions are not evaluated: one that excludes pull/ branches names them.
const (
	// forkBranch is a branch name of a pull request from a fork.
	forkBranch = "pull/123"
	// maxPatterns and maxPatternBytes bound the filter patterns compiled.
	maxPatterns, maxPatternBytes = 32, 1024
)

// facts are the properties of a workflow that its jobs inherit: it has a
// schedule trigger, a when or unless condition, one that names pull/ branches.
type facts struct{ schedule, conditional, fork bool }

func workflowFacts(w *parse.YAMLValue) facts {
	when, unless := member(w, "when"), member(w, "unless")
	f := facts{conditional: when != nil || unless != nil, fork: namesPull(when) || namesPull(unless)}
	if triggers := member(w, "triggers"); triggers != nil {
		for _, e := range triggers.Elems {
			f.schedule = f.schedule || member(e, "schedule") != nil
		}
	}
	return f
}

// namesPull reports whether a text of the subtree names the pull/ branches.
func namesPull(v *parse.YAMLValue) bool {
	if v == nil || (len(v.Text) <= maxPatternBytes && explicitPull(v.Text)) {
		return v != nil
	}
	return slices.ContainsFunc(v.Elems, namesPull) ||
		slices.ContainsFunc(v.Members, func(m parse.YAMLMember) bool { return namesPull(m.Value) })
}

func explicitPull(s string) bool { return strings.Contains(strings.ReplaceAll(s, `\/`, "/"), "pull/") }

// trigger returns one trigger and adds it to those of the pipeline.
func (l *loader) trigger(name, trust string, at model.Loc) model.Value {
	t := model.CITrigger(name, trust, at)
	if key := name + "|" + trust; !l.seen[key] {
		l.seen[key] = true
		l.triggers = append(l.triggers, t)
	}
	return t
}

func (l *loader) jobTriggers(f facts, filters *parse.YAMLValue, at model.Loc) model.Value {
	if f.schedule {
		return model.NewList([]model.Value{l.trigger("schedule", model.CITrusted, at)}, at)
	}
	var out []model.Value
	branches, tags := member(filters, "branches"), member(filters, "tags")
	if !ignoresAll(branches) {
		trust := l.branchTrust(branches)
		if f.fork {
			trust = model.CIFork
		}
		out = append(out, l.trigger("push", trust, at))
	}
	if (member(tags, "only") != nil || member(tags, "ignore") != nil) && !ignoresAll(tags) {
		out = append(out, l.trigger("tag", model.CITrusted, at))
	}
	return model.NewList(out, at)
}

// patterns returns the names and regular expressions of only or ignore;
// ok is false when they are not all plain strings or are too many.
func patterns(v *parse.YAMLValue) (out []string, ok bool) {
	elems := []*parse.YAMLValue{v}
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return nil, true
	case v.Kind == parse.YAMLSeq:
		elems = v.Elems
	}
	if len(elems) > maxPatterns {
		return nil, false
	}
	for _, e := range elems {
		if e.Kind != parse.YAMLString || strings.Contains(e.Text, "<<") || len(e.Text) > maxPatternBytes {
			return nil, false
		}
		out = append(out, e.Text)
	}
	return out, true
}

// ignoresAll reports whether a branch or tag filter ignores every name.
func ignoresAll(filter *parse.YAMLValue) bool {
	ignore, _ := patterns(member(filter, "ignore"))
	return slices.Contains(ignore, "/.*/") || slices.Contains(ignore, "/.+/")
}

// matchesFork reports whether a pattern matches a pull/<number> branch. A
// pattern between slashes is a regular expression over the whole name;
// known is false when it does not compile here.
func (l *loader) matchesFork(p string) (match, known bool) {
	if len(p) < 2 || !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") {
		return p == forkBranch, true
	}
	if r, ok := l.forkMatch[p]; ok {
		return r[0], r[1]
	}
	re, err := regexp.Compile(`^(?:` + p[1:len(p)-1] + `)$`)
	match, known = err == nil && re.MatchString(forkBranch), err == nil
	l.forkMatch[p] = [2]bool{match, known}
	return match, known
}

// branchTrust is the trust of the push trigger under a branch filter, ""
// (Unknown) unless the filter decides it.
func (l *loader) branchTrust(branches *parse.YAMLValue) string {
	only, okOnly := patterns(member(branches, "only"))
	ignore, okIgnore := patterns(member(branches, "ignore"))
	if !okOnly || !okIgnore {
		return ""
	}
	if slices.ContainsFunc(only, explicitPull) {
		return model.CIFork
	}
	for _, p := range ignore {
		if match, known := l.matchesFork(p); known && match {
			return model.CITrusted
		}
	}
	for _, p := range only {
		if match, known := l.matchesFork(p); !known || match {
			return ""
		}
	}
	if len(only) == 0 {
		return ""
	}
	return model.CITrusted
}
