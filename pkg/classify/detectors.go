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
//     path ending in comments, reviews or replies is outbound, and so is a
//     graphql call whose query is or may be a commentMutation.
//   - az_devops_invoke: a --http-method other than GET with --resource
//     threads or comments, or a resource that is not visible, is outbound,
//     and any other visible method that is not GET is publish (project
//     decision). GET, no method and a method that is an expansion keep the
//     class of the entry.
//   - http_client (curl, wget, http, xh; §6.6 rule 2.2): a write marker
//     raises the class to publish; an API destination found afterwards
//     raises it to outbound.
func applyDetector(name string, m *NetMatch, p *parsed, args []string, write bool, methods []string) {
	set := func(c Class) { m.Class, m.Destination = c, "detector:"+name }
	switch name {
	case "gh_api":
		onlyGet := len(methods) > 0 && !slices.ContainsFunc(methods, func(s string) bool { return s != "GET" })
		graphql := slices.ContainsFunc(p.args, func(w string) bool { return strings.TrimPrefix(w, "/") == "graphql" })
		if write && !onlyGet && (slices.ContainsFunc(p.args, commentPath) || graphql && commentMutation(args)) {
			set(ClassOutbound)
		}
	case "az_devops_invoke":
		// Every occurrence of an option is read and the strictest wins: which
		// one az uses when an option is repeated is not relied on.
		methods := azNonGet(args)
		switch {
		case len(methods) == 0: // GET, or no method: the class of the entry
		case slices.ContainsFunc(azOption(args, "--resource"), func(r string) bool {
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

// azOption returns the values of every occurrence of a long option of az in
// args. A shortened name (--http-meth) counts too: az may complete it, and a
// value under a name az refuses can only raise the class.
func azOption(args []string, option string) []string {
	var names []string
	for n := len("--") + 1; n <= len(option); n++ {
		names = append(names, option[:n])
	}
	return optionValues(args, strings.Join(names, "|"))
}

// azNonGet returns the values of every --http-method of an az devops invoke
// call that are not GET.
func azNonGet(args []string) []string {
	return slices.DeleteFunc(azOption(args, "--http-method"), func(v string) bool { return strings.EqualFold(v, "GET") })
}

// azReads reports whether an az devops invoke call only reads: no method
// other than GET and no --in-file. Classify lowers such a call to read.
func azReads(args []string) bool {
	return len(azNonGet(args)) == 0 && len(azOption(args, "--in-file")) == 0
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

// commentMutation reports whether the fields of a gh api graphql call name a
// mutation that writes a comment, a review, an issue or a discussion. A
// query that is a file or begins with an expansion is not visible, so it may
// be one. An expansion further on is not enough: "$" also begins the
// variables of GraphQL.
func commentMutation(args []string) bool {
	return slices.ContainsFunc(bodyValues(args, []string{"-f", "--raw-field", "-F", "--field", "--input"}), func(v string) bool {
		name, query, field := strings.Cut(v, "=")
		if !field {
			query = v
		} else if name != "query" {
			return strings.ContainsAny(name, "$`") // the name of the field is not visible either
		}
		if query != "" && strings.ContainsRune("@$`", rune(query[0])) {
			return true
		}
		return slices.ContainsFunc([]string{
			"addComment", "addPullRequestReview", "submitPullRequestReview", "addDiscussionComment",
			"updateIssueComment", "updatePullRequestReview", "updateDiscussionComment", "createIssue", "createDiscussion",
		}, func(mutation string) bool { return strings.Contains(query, mutation) })
	})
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
