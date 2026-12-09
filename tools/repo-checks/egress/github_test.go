// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// githubFlags are the flags that start organisation mode and the flag that
// names another API host.
func githubFlags() []string { return []string{"--github-org", "--github-repo", "--github-api-url"} }

// githubRow checks the organisation-mode row of the host table (NFR-2.2,
// NFR-0.1): one row whose command cell names both trigger flags, whose
// hosts are api.github.com or the one host of --github-api-url, whose cell
// "When" names the trigger flags and whose last cell names the token header,
// every endpoint and the body key. It returns what is missing. The row is
// not one of the traced binary: its component cell differs from `secruna`,
// because the traced suite refuses a host for any command but feed update,
// login and logout, and has no case that could reach a simulated API.
func githubRow(doc string) []string {
	var rows [][]string

	for _, line := range strings.Split(doc, "\n") {
		if cols := strings.Split(line, "|"); len(cols) == 7 && strings.Contains(cols[2], "--github-") {
			rows = append(rows, cols)
		}
	}

	if len(rows) != 1 {
		return []string{fmt.Sprintf("%d rows of the host table name a --github- flag in the command cell, want 1", len(rows))}
	}

	var bad []string

	need := func(cell int, name string, wants ...string) {
		for _, want := range wants {
			if !strings.Contains(rows[0][cell], want) {
				bad = append(bad, fmt.Sprintf("the cell %q lacks %s", name, want))
			}
		}
	}

	need(2, "Command", "`secruna scan --github-org ORG`", "`secruna scan --github-repo OWNER/REPO`")
	need(3, "Hosts contacted", "`api.github.com`", "`--github-api-url https://HOST/api/v3`")
	need(4, "When", "`--github-org`", "`--github-repo`")
	need(5, "Fields sent", "`Authorization`", "`GET /orgs/{org}/repos`", "`GET /repos/{owner}/{repo}/git/trees/{ref}`",
		"`GET /repos/{owner}/{repo}/contents/{path}`", "`GET /repos/{owner}/{repo}/actions/permissions/workflow`", "`POST /graphql`", "`query`")

	if strings.TrimSpace(rows[0][1]) == "`secruna`" {
		bad = append(bad, "the row is one of the traced binary (component `secruna`): the traced suite has no case for it")
	}

	return bad
}

// TestGitHubOrganisationModeRow is the documentation half of the egress
// check of organisation mode: PRIVACY.md lists the host, the trigger flags
// and the fields sent, and the table still parses for the traced suite with
// `secruna scan` contacting no host. That holds while the binary offers
// none of the flags, which the real help shows; the run that records the
// hosts is TestOrganisationModeContactsOnlyTheConfiguredHost of
// internal/scan/github, in process. Once the help lists a flag, this test
// fails: the row then belongs to the traced binary and needs a traced case.
func TestGitHubOrganisationModeRow(t *testing.T) {
	raw, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}

	doc := string(raw)
	for _, p := range githubRow(doc) {
		t.Errorf("PRIVACY.md, organisation mode: %s", p)
	}

	rows, err := parsePrivacy(doc)
	if err != nil {
		t.Fatalf("PRIVACY.md no longer parses for the traced suite: %v", err)
	}

	if hosts, ok := rows["scan"]; !ok || len(hosts) != 0 {
		t.Errorf("the row of the traced `secruna scan` lists hosts %v, want none", hosts)
	}

	for key := range rows {
		if strings.Contains(key, "github") {
			t.Errorf("the traced suite reads a row %q, for which it has no case", key)
		}
	}

	var out, errOut bytes.Buffer
	if code := cli.Run(t.Context(), []string{"scan", "--help"}, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"}); code != 0 {
		t.Fatalf("secruna scan --help: exit %d", code)
	}

	_, flags, err := parseHelp(out.String() + errOut.String())
	if err != nil || len(flags) < 10 {
		t.Fatalf("secruna scan --help: %d flags, error %v", len(flags), err)
	}

	for _, f := range flags {
		for _, g := range githubFlags() {
			if f == g {
				t.Errorf("secruna scan now offers %s: trace the binary behind the recording proxy and make the organisation-mode row a row of `secruna`", f)
			}
		}
	}
}

// TestGitHubRowCheckCanFail is the negative control of the row check: a
// table without the row, with another host, without a trigger flag or a
// field, with the row twice, or with the row as one of the traced binary
// does not pass.
func TestGitHubRowCheckCanFail(t *testing.T) {
	t.Parallel()

	const row = "| `secruna` (organisation mode) | `secruna scan --github-org ORG`, `secruna scan --github-repo OWNER/REPO` | `api.github.com`, " +
		"or the host of `--github-api-url https://HOST/api/v3` | Only with `--github-org` or `--github-repo` | `GET /orgs/{org}/repos`, " +
		"`GET /repos/{owner}/{repo}/git/trees/{ref}`, `GET /repos/{owner}/{repo}/contents/{path}`, " +
		"`GET /repos/{owner}/{repo}/actions/permissions/workflow`, `POST /graphql` with `query`; `Authorization` |\n"
	const scan = "| `secruna` | `secruna scan` | none | — | — |\n"

	if bad := githubRow(scan + row); len(bad) != 0 {
		t.Fatalf("the complete row: %q, want nothing", bad)
	}

	for name, tc := range map[string]struct{ doc, want string }{
		"no row":            {scan, "0 rows"},
		"the row twice":     {scan + row + row, "2 rows"},
		"another host":      {scan + strings.Replace(row, "`api.github.com`", "`example.com`", 1), "lacks `api.github.com`"},
		"no enterprise":     {scan + strings.Replace(row, "`--github-api-url https://HOST/api/v3`", "another host", 1), "lacks `--github-api-url"},
		"no trigger flag":   {scan + strings.Replace(row, "or `--github-repo`", "", 1), `"When" lacks ` + "`--github-repo`"},
		"no command":        {scan + strings.Replace(row, ", `secruna scan --github-repo OWNER/REPO`", "", 1), `"Command" lacks`},
		"no token header":   {scan + strings.Replace(row, "`Authorization`", "a header", 1), "lacks `Authorization`"},
		"no endpoint":       {scan + strings.Replace(row, "`POST /graphql`", "a query", 1), "lacks `POST /graphql`"},
		"the traced binary": {scan + strings.Replace(row, "`secruna` (organisation mode)", "`secruna`", 1), "traced suite has no case"},
	} {
		if bad := strings.Join(githubRow(tc.doc), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}
}
