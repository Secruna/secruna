// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"errors"
	"regexp"
	"strings"
)

// Contact placeholders of sdl.md §7.1 that SECURITY.md may replace with the
// real channels.
func contacts() []string {
	return []string{
		"security@secruna.com",
		"https://github.com/secruna/secruna/security/advisories/new",
	}
}

var errNoBlock = errors.New("no block between the markers")

// markerLine is a line that holds only a claims marker comment.
var markerLine = regexp.MustCompile(`^\s*<!--\s*claims?:[^>]*-->\s*$`)

// Normalise makes two policy texts comparable: it drops lines that hold only a
// claims marker, replaces the contact placeholders by "<contact>", removes
// trailing blanks and ends the text with one newline.
func Normalise(text string) string {
	var kept []string

	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if markerLine.MatchString(line) {
			continue
		}

		for _, contact := range contacts() {
			line = strings.ReplaceAll(line, contact, "<contact>")
		}

		kept = append(kept, strings.TrimRight(line, " \t"))
	}

	return strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n"
}

// Between returns the lines strictly between the first line that contains
// begin and the next line that contains end.
func Between(text, begin, end string) (string, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	for i, line := range lines {
		if !strings.Contains(line, begin) {
			continue
		}

		for j := i + 1; j < len(lines); j++ {
			if strings.Contains(lines[j], end) {
				return strings.Join(lines[i+1:j], "\n"), nil
			}
		}

		break
	}

	return "", errNoBlock
}
