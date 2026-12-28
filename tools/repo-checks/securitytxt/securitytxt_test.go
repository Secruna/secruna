// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package securitytxt_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/securitytxt"
)

// now is the fixed clock of every test: no test reads the real clock.
func now() time.Time { return time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC) }

// committed is the file that the website publishes.
const committed = "../../../docs/public/.well-known/security.txt"

// base is a valid file without an Expires line; the cases add or replace lines.
const base = "Contact: mailto:security@example.com\n" +
	"Policy: https://example.com/SECURITY.md\n" +
	"Preferred-Languages: en\n" +
	"Canonical: https://example.com/.well-known/security.txt\n"

func withExpires(value string) string { return base + "Expires: " + value + "\n" }

// committedClock is a clock 60 days before the Expires of the committed file,
// so that renewing the file needs no change here. Whether the committed file
// is valid with the real clock is checked by the workflow securitytxt.yml.
func committedClock(t *testing.T) func() time.Time {
	t.Helper()

	for _, line := range strings.Split(string(read(t, committed)), "\n") {
		if value, ok := strings.CutPrefix(line, "Expires:"); ok {
			expires, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
			if err != nil {
				t.Fatal(err)
			}

			return func() time.Time { return expires.AddDate(0, 0, -60) }
		}
	}

	t.Fatal("the committed file has no Expires line")

	return nil
}

func read(t *testing.T, name string) []byte {
	t.Helper()

	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}

	return content
}

// The committed file and the valid fixture pass, also with CRLF line ends.
func TestValidFilesPass(t *testing.T) {
	t.Parallel()

	valid := read(t, filepath.Join("testdata", "valid.txt"))

	for _, tc := range []struct {
		name    string
		content []byte
		now     time.Time
	}{
		{"committed", read(t, committed), committedClock(t)()},
		{"valid.txt", valid, now()},
		{"crlf", bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n")), now()},
	} {
		if problems := securitytxt.Check(tc.content, tc.now); len(problems) != 0 {
			t.Errorf("%s: Check = %q, want no problem", tc.name, problems)
		}
	}
}

// The committed file is valid, and it names SECURITY.md as the policy and the
// product domain as the canonical location (sdl.md §7.1).
func TestCommittedFileContent(t *testing.T) {
	t.Parallel()

	content := read(t, committed)
	if problems := securitytxt.Check(content, committedClock(t)()); len(problems) != 0 {
		t.Errorf("Check = %q, want no problem", problems)
	}

	text := string(content)

	for _, want := range []string{
		"Policy: https://github.com/secruna/secruna/blob/main/SECURITY.md\n",
		"Canonical: https://secruna.com/.well-known/security.txt\n",
		"Contact: mailto:security@secruna.com\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the committed file lacks %q", want)
		}
	}
}

// Expires must be more than 30 days and at most one year ahead.
func TestExpiryWindow(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		expires string
		want    string // a substring of the one problem; "" for none
	}{
		{"2026-12-23T00:00:01Z", ""}, // 30 days + 1 s: the lowest Expires that passes
		{"2027-11-23T00:00:00Z", ""},
		{"2026-11-24T00:00:00+02:00", "Expires is 0 days ahead"},
		{"2026-12-03T00:00:00Z", "Expires is 10 days ahead"},
		{"2026-12-23T00:00:00Z", "Expires is 30 days ahead"},
		{"2026-11-22T00:00:00Z", "Expires is in the past"},
		{"2027-11-23T00:00:01Z", "more than one year ahead"},
		{"2027-11-01", "Expires is not an RFC 3339 date and time"},
		{"tomorrow", "Expires is not an RFC 3339 date and time"},
	} {
		problems := securitytxt.Check([]byte(withExpires(tc.expires)), now())

		switch {
		case tc.want == "" && len(problems) != 0:
			t.Errorf("Expires %s: Check = %q, want no problem", tc.expires, problems)
		case tc.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.want)):
			t.Errorf("Expires %s: Check = %q, want one problem containing %q", tc.expires, problems, tc.want)
		}
	}
}

// The fixture with Expires 10 days ahead fails.
func TestFixtureExpiringIn10DaysFails(t *testing.T) {
	t.Parallel()

	problems := securitytxt.Check(read(t, filepath.Join("testdata", "expires-in-10-days.txt")), now())
	if len(problems) != 1 || !strings.Contains(problems[0], "Expires is 10 days ahead; it must be more than 30") {
		t.Errorf("Check = %q, want the 10-day problem", problems)
	}
}

// Every required field is checked for presence, count and form; anything
// unreadable is a problem, never a pass.
func TestFieldProblems(t *testing.T) {
	t.Parallel()

	valid := withExpires("2027-06-01T00:00:00Z")
	drop := func(field string) string {
		var kept []string

		for _, line := range strings.SplitAfter(valid, "\n") {
			if !strings.HasPrefix(line, field+":") {
				kept = append(kept, line)
			}
		}

		return strings.Join(kept, "")
	}

	for _, tc := range []struct {
		name, content, want string
	}{
		{"no Contact", drop("Contact"), "Contact is missing"},
		{"no Expires", drop("Expires"), "Expires is missing"},
		{"no Preferred-Languages", drop("Preferred-Languages"), "Preferred-Languages is missing"},
		{"no Canonical", drop("Canonical"), "Canonical is missing"},
		{"no Policy", drop("Policy"), "Policy is missing"},
		{"two Expires", valid + "Expires: 2027-06-01T00:00:00Z\n", "line 6: Expires appears more than once"},
		{"two Preferred-Languages", valid + "Preferred-Languages: de\n", "line 6: Preferred-Languages appears more than once"},
		{"second Expires in lower case", valid + "expires: 2020-01-01T00:00:00Z\n", "line 6: Expires appears more than once"},
		{"second Preferred-Languages in lower case", valid + "preferred-languages: de\n", "line 6: Preferred-Languages appears more than once"},
		{"lower-case Expires in the past", drop("Expires") + "EXPIRES: 2020-01-01T00:00:00Z\n", "line 5: Expires is in the past"},
		{"Contact over http", valid + "Contact: http://example.com/report\n", "line 6: Contact must be a mailto:, tel: or https: URI"},
		{"empty Contact", valid + "Contact:\n", "line 6: Contact must be a mailto:, tel: or https: URI"},
		{"Canonical over http", drop("Canonical") + "Canonical: http://example.com/.well-known/security.txt\n", "line 5: Canonical must be an https: URI"},
		{"Policy not SECURITY.md", drop("Policy") + "Policy: https://example.com/policy.html\n", "line 5: Policy must be an https: URI of SECURITY.md"},
		{"empty language", drop("Preferred-Languages") + "Preferred-Languages: en, ,de\n", "line 5: Preferred-Languages must be a comma-separated list of language tags"},
		{"one-letter language", drop("Preferred-Languages") + "Preferred-Languages: e\n", "line 5: Preferred-Languages must be"},
		{"language with a malformed subtag", drop("Preferred-Languages") + "Preferred-Languages: en-x1\n", "line 5: Preferred-Languages must be"},
		{"Encryption over http", valid + "Encryption: http://example.com/key.txt\n", "line 6: Encryption must be an https:, dns: or openpgp4fpr: URI"},
		{"Acknowledgments over http", valid + "Acknowledgments: http://example.com/thanks\n", "line 6: Acknowledgments must be an https: URI"},
		{"empty Hiring", valid + "hiring:\n", "line 6: Hiring must be an https: URI"},
		{"CSAF not the provider metadata", valid + "CSAF: https://example.com/csaf\n", "line 6: CSAF must be an https: URI of provider-metadata.json"},
		{"not a field", valid + "just some text\n", "line 6: not a field line"},
		{"bad field name", valid + "Con tact: mailto:a@example.com\n", "line 6: not a field line"},
		{"empty file", "", "Contact is missing"},
		{"not UTF-8", valid + "Acknowledgments: \xff\n", "the file is not UTF-8"},
		{"signed", "-----BEGIN PGP SIGNED MESSAGE-----\n" + valid, "line 1: not a field line"},
		{"space in a URI", valid + "Contact: https://example.com/a b\n", "line 6: Contact must be a mailto:, tel: or https: URI"},
		{"non-ASCII URI", valid + "Hiring: https://example.com/caf\u00e9\n", "line 6: Hiring must be an https: URI"},
		{"bad percent escape", valid + "Contact: mailto:a%zz@example.com\n", "line 6: Contact must be a mailto:, tel: or https: URI"},
		{"no space after the colon", valid + "Contact:mailto:a@example.com\n", "line 6: exactly one space must follow the colon"},
		{"two spaces after the colon", valid + "Contact:  mailto:a@example.com\n", "line 6: exactly one space must follow the colon"},
		{"tab after the colon", valid + "Contact:\tmailto:a@example.com\n", "line 6: exactly one space must follow the colon"},
		{"extension without a space", valid + "X-Extension:anything\n", "line 6: exactly one space must follow the colon"},
		{"control character in a comment", valid + "# a\x00b\n", "line 6: a control character"},
		{"bare carriage return", valid + "# a\rContact: mailto:a@example.com\n", "line 6: a control character"},
		{"no line end after the last line", strings.TrimSuffix(valid, "\n"), "line 5: the line end is missing"},
		{"too large", valid + "# " + strings.Repeat("x", securitytxt.MaxSize) + "\n", "the file is larger than"},
	} {
		problems := securitytxt.Check([]byte(tc.content), now())

		found := false
		for _, problem := range problems {
			found = found || strings.Contains(problem, tc.want)
		}

		if !found {
			t.Errorf("%s: Check = %q, want a problem containing %q", tc.name, problems, tc.want)
		}
	}
}

// Well-formed optional fields, extension fields and language tags pass, and so
// do repeated Contact, Canonical and Policy lines: RFC 9116 limits only
// Expires and Preferred-Languages to one.
func TestOptionalFieldsAndLanguagesPass(t *testing.T) {
	t.Parallel()

	valid := withExpires("2027-06-01T00:00:00Z")

	for _, line := range []string{
		"Encryption: https://example.com/key.txt",
		"Encryption: dns:abc._openpgpkey.example.com?type=OPENPGPKEY",
		"Encryption: openpgp4fpr:0123456789abcdef0123456789abcdef01234567",
		"Acknowledgments: https://example.com/thanks",
		"Hiring: https://example.com/jobs",
		"CSAF: https://example.com/.well-known/csaf/provider-metadata.json",
		"X-Extension: anything",
		"X_Extension.2: anything",
		"Contact: tel:+1-201-555-0123",
		"Contact: https://example.com/a%20b?c=d#e",
		"Canonical: https://www.example.com/.well-known/security.txt",
		"Policy: https://example.com/de/SECURITY.md",
		"Hiring: https://example.com/jobs \t",
		"# caf\u00e9\tcomment",
		" ",
	} {
		if problems := securitytxt.Check([]byte(valid+line+"\n"), now()); len(problems) != 0 {
			t.Errorf("%s: Check = %q, want no problem", line, problems)
		}
	}

	for _, tags := range []string{"en", "de-CH, fil", "zh-Hant-TW", "zh-yue", "es-419", "de-DE-1996", "sl-rozaj"} {
		content := strings.Replace(valid, "Languages: en", "Languages: "+tags, 1)
		if problems := securitytxt.Check([]byte(content), now()); len(problems) != 0 {
			t.Errorf("Preferred-Languages %s: Check = %q, want no problem", tags, problems)
		}
	}
}

// A problem names the line and the field, never the value (S2: an error never
// echoes the input).
func TestProblemsDoNotEchoTheInput(t *testing.T) {
	t.Parallel()

	const canary = "canary-7f3a"

	content := withExpires(canary) + "Contact: http://" + canary + ".example.com\n" + canary + "\n" +
		"Policy: https://" + canary + ".example.com/x\n" + "Canonical: ftp://" + canary + "\n"

	problems := securitytxt.Check([]byte(content), now())
	if len(problems) < 5 {
		t.Fatalf("Check = %q, want at least five problems", problems)
	}

	for _, problem := range problems {
		if strings.Contains(problem, canary) {
			t.Errorf("problem %q echoes the input", problem)
		}
	}
}

// The file must name the URL it was fetched from in one of its Canonical
// lines; anything but the same text does not match.
func TestCheckCanonical(t *testing.T) {
	t.Parallel()

	const location = "https://example.com/.well-known/security.txt"

	other := strings.Replace(base, location, "https://www.example.com/.well-known/security.txt", 1)

	for _, tc := range []struct {
		name, content, url string
		ok                 bool
	}{
		{"the only Canonical", base, location, true},
		{"CRLF line ends", strings.ReplaceAll(base, "\n", "\r\n"), location, true},
		{"the second Canonical, lower-case name", other + "canonical: " + location + "\n", location, true},
		{"another host", other, location, false},
		{"another path", base, "https://example.com/security.txt", false},
		{"only in a comment", other + "# Canonical: " + location + "\n", location, false},
		{"only in another field", other + "Hiring: " + location + "\n", location, false},
		{"no Canonical", "Contact: mailto:a@example.com\n", location, false},
		{"empty URL", base + "Canonical:\n", "", false},
	} {
		text := securitytxt.CheckCanonical([]byte(tc.content), tc.url)
		if (text == "") != tc.ok || strings.Contains(text, "example.com") {
			t.Errorf("%s: CheckCanonical = %q, want ok = %v and no echo of the input", tc.name, text, tc.ok)
		}
	}
}

// Main: 0 for a valid file, 1 for a problem, 2 when it cannot run.
func TestMainExitCodes(t *testing.T) {
	t.Parallel()

	env := securitytxt.Env{Now: now}
	committedEnv := securitytxt.Env{Now: committedClock(t)}

	const location = "https://secruna.com/.well-known/security.txt"

	for _, tc := range []struct {
		name string
		args []string
		env  securitytxt.Env
		code int
		out  string
	}{
		{"valid", []string{committed}, committedEnv, kit.ExitClean, "valid; Expires is 60 days ahead"},
		{"10 days", []string{filepath.Join("testdata", "expires-in-10-days.txt")}, env, kit.ExitViolation, "Expires is 10 days ahead"},
		{"media type", []string{"-content-type", "text/plain; charset=utf-8", committed}, committedEnv, kit.ExitClean, "valid;"},
		{"media type in capitals", []string{"-content-type", "Text/Plain;charset=UTF-8", committed}, committedEnv, kit.ExitClean, "valid;"},
		{"HTML", []string{"-content-type", "text/html; charset=utf-8", committed}, committedEnv, kit.ExitViolation, "Content-Type must be"},
		{"other charset", []string{"-content-type", "text/plain; charset=iso-8859-1", committed}, committedEnv, kit.ExitViolation, "Content-Type must be"},
		{"no charset", []string{"-content-type", "text/plain", committed}, committedEnv, kit.ExitViolation, "Content-Type must be"},
		{"empty media type", []string{"-content-type", "", committed}, committedEnv, kit.ExitViolation, "Content-Type must be"},
		{"fetched from Canonical", []string{"-url", location, committed}, committedEnv, kit.ExitClean, "valid;"},
		{"fetched from elsewhere", []string{"-url", "https://example.com/.well-known/security.txt", committed}, committedEnv, kit.ExitViolation, "Canonical does not name"},
		{"empty URL", []string{"-url", "", committed}, committedEnv, kit.ExitViolation, "Canonical does not name"},
		{"media type and URL", []string{"-content-type", "text/plain; charset=utf-8", "-url", location, committed}, committedEnv, kit.ExitClean, "valid;"},
		{"HTML from the right URL", []string{"-content-type", "text/html", "-url", location, committed}, committedEnv, kit.ExitViolation, "Content-Type must be"},
		{"a second URL does not hide the first", []string{"-url", "https://example.com/", "-url", location, committed}, committedEnv, kit.ExitViolation, "Canonical does not name"},
		{"URL without a file", []string{"-url", location}, env, kit.ExitCannotRun, "usage"},
		{"unknown flag", []string{"-type", "text/plain", committed}, committedEnv, kit.ExitCannotRun, "usage"},
		{"missing file", []string{filepath.Join("testdata", "absent.txt")}, env, kit.ExitCannotRun, "cannot read"},
		{"no argument", nil, env, kit.ExitCannotRun, "usage"},
		{"two arguments", []string{committed, committed}, env, kit.ExitCannotRun, "usage"},
		{"no clock", []string{committed}, securitytxt.Env{}, kit.ExitCannotRun, "no clock"},
	} {
		var stdout, stderr bytes.Buffer

		code := securitytxt.Main(context.Background(), tc.args, &stdout, &stderr, tc.env)
		if code != tc.code || !strings.Contains(stdout.String()+stderr.String(), tc.out) {
			t.Errorf("%s: Main = %d, output %q; want %d and %q", tc.name, code, stdout.String()+stderr.String(), tc.code, tc.out)
		}
	}
}

// Check never panics, and an input that is not a valid file never passes.
func FuzzCheck(f *testing.F) {
	f.Add([]byte(withExpires("2027-06-01T00:00:00Z")))
	f.Add([]byte("Contact:\nExpires:\n"))
	f.Add([]byte("\xff:\x00"))

	f.Fuzz(func(t *testing.T, content []byte) {
		problems := securitytxt.Check(content, now())
		if len(problems) == 0 && !bytes.Contains(bytes.ToLower(content), []byte("expires:")) {
			t.Errorf("Check passed a file without Expires: %q", content)
		}
	})
}
