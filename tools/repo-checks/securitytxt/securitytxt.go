// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// MaxSize is the largest file the check reads, in bytes.
const MaxSize = 64 << 10

// MinAhead is how far ahead Expires must at least be (strictly more).
const MinAhead = 30 * 24 * time.Hour

// Env is what Main needs from the process. A nil Now is refused.
type Env struct {
	Now func() time.Time
}

var (
	// fieldName is the field-name of RFC 5322: printable ASCII without a colon.
	fieldName = regexp.MustCompile(`^[!-9;-~]+$`)
	// uriText is the characters of RFC 3986: url.Parse alone lets a space, a
	// letter outside ASCII and a malformed escape of a mailto: URI through.
	uriText = regexp.MustCompile(`^([A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+$`)
	// language is the langtag of RFC 5646 without extensions and private use:
	// language, extended language, script, region and variants. The registry of
	// subtags is not consulted.
	language = regexp.MustCompile(`(?i)^([a-z]{2,3}(-[a-z]{3}){0,3}|[a-z]{4,8})` +
		`(-[a-z]{4})?(-([a-z]{2}|[0-9]{3}))?(-([a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*$`)
)

type fieldSpec struct {
	name     string
	required bool
	once     bool
}

// fields lists the fields the check knows, in the order the required ones are
// reported when missing; once marks those RFC 9116 allows only once.
func fields() []fieldSpec {
	return []fieldSpec{
		{name: "Contact", required: true},
		{name: "Expires", required: true, once: true},
		{name: "Preferred-Languages", required: true, once: true},
		{name: "Canonical", required: true},
		{name: "Policy", required: true},
		{name: "Encryption"},
		{name: "Acknowledgments"},
		{name: "Hiring"},
		{name: "CSAF"},
	}
}

// Check returns the problems of one file in line order, then the missing
// fields; none means valid. A problem names the line and the field, never the
// value. now is the reference for the Expires window.
func Check(content []byte, now time.Time) []string {
	if len(content) > MaxSize {
		return []string{fmt.Sprintf("the file is larger than %d bytes", MaxSize)}
	}

	if !utf8.Valid(content) {
		return []string{"the file is not UTF-8"}
	}

	var problems []string

	seen := make(map[string]int)
	report := func(number int, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("line %d: ", number)+fmt.Sprintf(format, args...))
	}

	lines := strings.Split(string(content), "\n")

	for index, line := range lines {
		number := index + 1
		line = strings.TrimSuffix(line, "\r")

		if strings.ContainsFunc(line, isControl) {
			report(number, "a control character")

			continue
		}

		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, ":")
		if !ok || !fieldName.MatchString(key) {
			report(number, "not a field line")

			continue
		}

		if len(value) < 2 || value[0] != ' ' || value[1] == ' ' || value[1] == '\t' {
			report(number, "exactly one space must follow the colon, then the value")
		}

		name := canonical(key)
		if name == "" {
			continue // a field this check does not know: RFC 9116 allows extensions
		}

		seen[name]++
		if seen[name] > 1 && once(name) {
			report(number, "%s appears more than once", name)

			continue
		}

		if text := checkValue(name, strings.TrimSpace(value), now); text != "" {
			report(number, "%s", text)
		}
	}

	if last := len(lines); lines[last-1] != "" {
		report(last, "the line end is missing")
	}

	for _, field := range fields() {
		if field.required && seen[field.name] == 0 {
			problems = append(problems, field.name+" is missing")
		}
	}

	return problems
}

// CheckContentType returns the problem of the Content-Type a server sent with
// the file, or "" for text/plain in UTF-8 (RFC 9116 section 3). An absent or
// unreadable value is a problem.
func CheckContentType(value string) string {
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil || mediaType != "text/plain" || !strings.EqualFold(params["charset"], "utf-8") {
		return "Content-Type must be text/plain; charset=utf-8"
	}

	return ""
}

// CheckCanonical returns the problem of a file that was fetched from location,
// or "" when one of its Canonical lines is exactly that URL: RFC 9116 section
// 2.5.2 tells a reader not to trust a file that names only other locations.
func CheckCanonical(content []byte, location string) string {
	for _, line := range strings.Split(string(content), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok && location != "" && canonical(key) == "Canonical" && strings.TrimSpace(value) == location {
			return ""
		}
	}

	return "Canonical does not name the URL the file was fetched from"
}

// isControl reports a control character that RFC 9116 allows in no line.
func isControl(r rune) bool { return (r < ' ' && r != '\t') || r == 0x7f }

func canonical(key string) string {
	for _, field := range fields() {
		if strings.EqualFold(key, field.name) {
			return field.name
		}
	}

	return ""
}

func once(name string) bool {
	for _, field := range fields() {
		if field.name == name {
			return field.once
		}
	}

	return false
}

func checkValue(name, value string, now time.Time) string {
	switch name {
	case "Contact":
		if u := parseURI(value); u == nil || (u.Scheme != "mailto" && u.Scheme != "tel" && !isHTTPS(u)) {
			return "Contact must be a mailto:, tel: or https: URI"
		}
	case "Canonical", "Acknowledgments", "Hiring":
		if u := parseURI(value); u == nil || !isHTTPS(u) {
			return name + " must be an https: URI"
		}
	case "Encryption":
		if u := parseURI(value); u == nil || (u.Scheme != "dns" && u.Scheme != "openpgp4fpr" && !isHTTPS(u)) {
			return "Encryption must be an https:, dns: or openpgp4fpr: URI"
		}
	case "CSAF":
		if u := parseURI(value); u == nil || !isHTTPS(u) || !strings.HasSuffix(u.Path, "/provider-metadata.json") {
			return "CSAF must be an https: URI of provider-metadata.json"
		}
	case "Policy":
		if u := parseURI(value); u == nil || !isHTTPS(u) || !strings.HasSuffix(u.Path, "/SECURITY.md") {
			return "Policy must be an https: URI of SECURITY.md"
		}
	case "Preferred-Languages":
		for _, tag := range strings.Split(value, ",") {
			if !language.MatchString(strings.TrimSpace(tag)) {
				return "Preferred-Languages must be a comma-separated list of language tags"
			}
		}
	case "Expires":
		return checkExpires(value, now)
	}

	return ""
}

func checkExpires(value string, now time.Time) string {
	expires, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return "Expires is not an RFC 3339 date and time"
	}

	ahead := expires.Sub(now)

	switch {
	case ahead < 0:
		return "Expires is in the past"
	case ahead <= MinAhead:
		return fmt.Sprintf("Expires is %d days ahead; it must be more than 30", int(ahead/(24*time.Hour)))
	case expires.After(now.AddDate(1, 0, 0)):
		return "Expires is more than one year ahead"
	}

	return ""
}

func parseURI(value string) *url.URL {
	u, err := url.Parse(value)
	if err != nil || !uriText.MatchString(value) || (u.Opaque == "" && u.Host == "") {
		return nil
	}

	return u
}

func isHTTPS(u *url.URL) bool { return u.Scheme == "https" && u.Host != "" }

// Main checks the one file named in args and, after "-content-type TYPE", the
// Content-Type it was served with and, after "-url URL", that Canonical names
// the URL it was fetched from: exit code 0 when it is valid, 1 for a problem,
// 2 when it cannot run (usage, unreadable file, no clock).
func Main(_ context.Context, args []string, stdout, stderr io.Writer, env Env) int {
	errs := kit.NewPrinter(stderr)

	var problems, locations []string

	for len(args) > 2 && (args[0] == "-content-type" || args[0] == "-url") {
		if args[0] == "-url" {
			locations = append(locations, args[1])
		} else if text := CheckContentType(args[1]); text != "" {
			problems = append(problems, text)
		}

		args = args[2:]
	}

	switch {
	case len(args) != 1:
		errs.Printf("securitytxt: usage: securitytxt [-content-type TYPE] [-url URL] FILE\n")

		return kit.ExitCannotRun
	case env.Now == nil:
		errs.Printf("securitytxt: no clock: failing closed\n")

		return kit.ExitCannotRun
	}

	content, err := readLimited(args[0])
	if err != nil {
		errs.Printf("securitytxt: cannot read %s: failing closed\n", args[0])

		return kit.ExitCannotRun
	}

	for _, location := range locations {
		if text := CheckCanonical(content, location); text != "" {
			problems = append(problems, text)
		}
	}

	now := env.Now()
	problems = append(problems, Check(content, now)...)
	out := kit.NewPrinter(stdout)

	for _, problem := range problems {
		out.Printf("securitytxt: %s: %s\n", args[0], problem)
	}

	if len(problems) == 0 {
		expires := expiresOf(content)
		out.Printf("securitytxt: %s: valid; Expires is %d days ahead\n", args[0], int(expires.Sub(now)/(24*time.Hour)))
	}

	switch {
	case out.Err() != nil || errs.Err() != nil:
		return kit.ExitInternal
	case len(problems) != 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

// expiresOf returns the Expires value of a file that Check found valid.
func expiresOf(content []byte) time.Time {
	for _, line := range strings.Split(string(content), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":"); ok && strings.EqualFold(key, "Expires") {
			expires, _ := time.Parse(time.RFC3339, strings.TrimSpace(value))

			return expires
		}
	}

	return time.Time{}
}

// readLimited reads at most MaxSize+1 bytes, so that Check sees an oversized
// file as too large without the whole file being read.
func readLimited(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	content, err := io.ReadAll(io.LimitReader(file, MaxSize+1))
	if closeErr := file.Close(); err == nil && closeErr != nil {
		err = closeErr
	}

	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	return content, nil
}
