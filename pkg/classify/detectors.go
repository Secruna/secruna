// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"slices"
	"strings"
)

// applyDetector runs the Go detector that a program or an entry names
// (guard-classification §6.7) and sets the class of m. write is the
// write marker of the segment and methods are the values of its method
// options. A name that is not a detector of this file changes nothing.
//
// A detector only raises: the read rules of the earlier classifier are not
// available to this package, so no detector lowers the class of
// the entry (fail closed). Classify alone lowers it, for the reads its
// conformance vectors require (azReads, actionsRead).
//
//   - gh_api: a write-marked call whose method options do not all say GET
//     (gh sends the fields of a GET as query) and that has a word that is a
//     path ending in comments, reviews or replies is outbound.
//   - az_devops_invoke: a --http-method other than GET with --resource
//     threads or comments is outbound, and any other visible method that is
//     not GET is publish (project decision). GET, no
//     method and a method that is an expansion keep the class of the entry.
//   - http_client (curl, wget, http, xh; §6.6 rule 2.2): a write marker
//     raises the class to publish; an API destination found afterwards
//     raises it to outbound.
func applyDetector(name string, m *NetMatch, p *parsed, args []string, write bool, methods []string) {
	set := func(c Class) { m.Class, m.Destination = c, "detector:"+name }
	switch name {
	case "gh_api":
		onlyGet := len(methods) > 0 && !slices.ContainsFunc(methods, func(s string) bool { return s != "GET" })
		if write && !onlyGet && slices.ContainsFunc(p.args, commentPath) {
			set(ClassOutbound)
		}
	case "az_devops_invoke":
		// Every occurrence of an option is read and the strictest wins: which
		// one az uses when an option is repeated is not relied on.
		methods := azNonGet(args)
		switch {
		case len(methods) == 0: // GET, or no method: the class of the entry
		case slices.ContainsFunc(azOptionValues(args, "--resource"), func(r string) bool {
			// A value az reads from a file (@file) or the shell fills in may be threads.
			return strings.EqualFold(r, "threads") || strings.EqualFold(r, "comments") || strings.ContainsAny(r, "$`@")
		}):
			set(ClassOutbound)
		case rank(m.Class) < rank(ClassPublish) && slices.ContainsFunc(methods, func(v string) bool { return !strings.ContainsAny(v, "$`") }):
			set(ClassPublish) // a method that is visible and not GET
		}
	case "http_client":
		if write && rank(m.Class) < rank(ClassPublish) {
			set(ClassPublish)
		}
	}
}

// azNonGet returns the values of every --http-method of an az devops invoke
// call that are not GET.
func azNonGet(args []string) []string {
	return slices.DeleteFunc(azOptionValues(args, "--http-method"), func(v string) bool { return strings.EqualFold(v, "GET") })
}

// azOptionValues returns the values of every occurrence of the az option
// name, written in full or abbreviated to a prefix (--http-meth): az may
// accept an unambiguous prefix, and an ambiguous one fails, so taking every
// prefix as the option only makes the result stricter.
func azOptionValues(args []string, name string) (values []string) {
	for i, w := range args {
		opt, value, inline := strings.Cut(w, "=")
		if len(opt) < 3 || !strings.HasPrefix(opt, "--") || !strings.HasPrefix(name, opt) {
			continue
		}
		if !inline && i+1 < len(args) {
			value = args[i+1]
		}
		values = append(values, value)
	}
	return values
}

// azReads reports whether an az devops invoke call only reads: no method
// other than GET and no --in-file. Classify lowers such a call to read.
func azReads(args []string) bool {
	sends := len(azOptionValues(args, "--in-file")) > 0
	return len(azNonGet(args)) == 0 && !sends
}

// ghReads reports whether a gh api call without a write marker only reads:
// every method option says GET, no word of the call is an expansion, and its
// path is an Actions read (actionsRead). A method or a path that the shell
// fills in at run time is not known to read. The value of a header option
// (-H, --header) may hold one: a token variable there does not change what
// the call does, and the credential rule of §6.6 weighs it.
func ghReads(methods, args, paths []string) bool {
	if slices.ContainsFunc(methods, func(m string) bool { return m != "GET" }) {
		return false
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == "-H" || w == "--header":
			i++ // the header value
		case strings.HasPrefix(w, "--header="), strings.HasPrefix(w, "-H") && len(w) > 2:
		case strings.ContainsAny(w, "$`"):
			return false
		}
	}
	return actionsRead(paths)
}

// actionsRead is the path half of the legacy "Actions read" rule of gh api
// (guard-classification §6.7): among words, the operands and option values
// of the call, exactly one is a repository path, it has the form
// [/]repos/<owner>/<repo>/actions/runs|jobs[/…][?…], and it names no action
// that changes a run. graphql is never a read.
func actionsRead(words []string) bool {
	paths := 0
	for _, w := range words {
		w = strings.TrimPrefix(w, "/")
		if w == "graphql" {
			return false
		}
		if !strings.HasPrefix(w, "repos/") {
			continue
		}
		paths++
		parts := strings.Split(w, "/")
		if len(parts) < 5 || parts[1] == "" || parts[2] == "" || parts[3] != "actions" {
			return false
		}
		if kind, _, _ := strings.Cut(parts[4], "?"); kind != "runs" && kind != "jobs" {
			return false
		}
		for _, verb := range [...]string{"rerun", "cancel", "approve", "pending_deployments", "deployment_protection_rule"} {
			if strings.Contains(w, verb) { // also rerun-failed-jobs and force-cancel
				return false
			}
		}
	}
	return paths == 1
}

// commentPath reports whether the last segment of an API path, without
// query and trailing slash, is comments, reviews or replies.
func commentPath(word string) bool {
	word, _, _ = strings.Cut(word, "?")
	word = strings.TrimRight(word, "/")
	switch word[strings.LastIndexByte(word, '/')+1:] {
	case "comments", "reviews", "replies":
		return true
	}
	return false
}
