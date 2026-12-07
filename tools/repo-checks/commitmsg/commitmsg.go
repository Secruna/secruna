// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package commitmsg

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// published lists commits that reached the public history before this check covered their problem. History is
// not rewritten after publication, so these stay; every other commit is checked. One "<full hash> <reason>" per line.
//
//go:embed published.txt
var published string

// Exempt reports whether the (possibly abbreviated) hash names a commit of the published list.
func Exempt(hash string) bool {
	if len(hash) < 7 {
		return false
	}
	for _, line := range strings.Split(published, "\n") {
		full, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if full != "" && !strings.HasPrefix(full, "#") && strings.HasPrefix(full, hash) {
			return true
		}
	}
	return false
}

// MaxSubject is the longest subject line allowed.
const MaxSubject = 72

var (
	subject = regexp.MustCompile(`^(feat|fix|perf|test|build|ci|docs|refactor|chore)(\([a-z0-9][a-z0-9-]*\))?!?: \S.*$`)
	// Merge and revert subjects are written by git itself.
	gitSubject  = regexp.MustCompile(`^(Merge |Revert ")`)
	attribution = regexp.MustCompile(`(?i)^\s*(co-authored-by:.*(claude|copilot|cursor|codex|chatgpt|gpt-|gemini|anthropic|openai|noreply@)|generated (with|by)\b|.*\bcreated with (claude|cursor|copilot|codex)\b)`)
)

// Check returns the problems of one commit message. Lines that git ignores
// (comment lines of the commit template) are skipped.
func Check(message string) []string {
	var lines []string

	for _, line := range strings.Split(strings.ReplaceAll(message, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}

		lines = append(lines, line)
	}

	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}

	if len(lines) == 0 {
		return []string{"the message is empty"}
	}

	var problems []string

	if !gitSubject.MatchString(lines[0]) {
		if !subject.MatchString(lines[0]) {
			problems = append(problems, "the subject is not in Conventional Commits form 'type(scope): text' with type feat, fix, perf, test, build, ci, docs, refactor or chore")
		}

		if length := utf8.RuneCountInString(lines[0]); length > MaxSubject {
			problems = append(problems, fmt.Sprintf("the subject has %d characters, at most %d are allowed", length, MaxSubject))
		}
	}

	if len(lines) > 1 && strings.TrimSpace(lines[1]) != "" {
		problems = append(problems, "the second line must be blank")
	}

	for index, line := range lines {
		if attribution.MatchString(line) {
			problems = append(problems, fmt.Sprintf("line %d is a tool or AI attribution line", index+1))
		}

		if hasEmoji(line) {
			problems = append(problems, fmt.Sprintf("line %d contains an emoji or pictograph", index+1))
		}
	}

	return problems
}

func hasEmoji(line string) bool {
	for _, r := range line {
		if (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) {
			return true
		}
	}

	return false
}

// SplitLog splits the output of "git log --format=%H%x00%B%x01" into
// hash and message pairs.
func SplitLog(log string) [][2]string {
	var commits [][2]string

	for _, record := range strings.Split(log, "\x01") {
		hash, message, ok := strings.Cut(strings.TrimLeft(record, "\n"), "\x00")
		if !ok || hash == "" {
			continue
		}

		commits = append(commits, [2]string{hash, message})
	}

	return commits
}

// Main runs the check and returns its exit code. With -file it checks one
// message (commit-msg hook); otherwise it checks every commit reachable from
// HEAD.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("commit-messages", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	file := flags.String("file", "", "check only the message in this file (commit-msg hook)")

	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	messages, err := collect(ctx, *root, *file)
	if err != nil {
		errOut.Printf("commit-messages: %v\n", err)

		return kit.ExitCannotRun
	}

	bad := 0

	for _, message := range messages {
		if Exempt(message[0]) {
			continue
		}
		problems := Check(message[1])
		if len(problems) > 0 {
			bad++
		}

		for _, problem := range problems {
			out.Printf("%s: %s\n", message[0], problem)
		}
	}

	if len(messages) == 0 {
		out.Printf("commit-messages: the repository has no commit yet; nothing to check\n")
	} else {
		out.Printf("commit-messages: %d messages checked, %d with problems\n", len(messages), bad)
	}

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case bad > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func collect(ctx context.Context, root, file string) ([][2]string, error) {
	if file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read the message: %w", err)
		}

		return [][2]string{{"message", string(content)}}, nil
	}

	if !kit.HasCommits(ctx, root) {
		return nil, nil
	}

	log, err := kit.Log(ctx, root, "%h%x00%B%x01")
	if err != nil {
		return nil, fmt.Errorf("read the history: %w", err)
	}

	return SplitLog(log), nil
}
