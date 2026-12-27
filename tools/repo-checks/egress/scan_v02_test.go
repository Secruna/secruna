// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// The egress checks of Scan v0.2 (NFR-0.1, NFR-1.4, NFR-2.2, NFR-2.3, NFR-2.4). The network switches that
// Scan v0.2 adds, --upload aside, are not flags of the binary yet, so no traced run of the binary can record their
// hosts. What this file checks instead:
//
//   - the job egress-enrolled of ci.yml still traces scan on an enrolled device, which is the run that records the
//     host of --upload: that flag the binary offers;
//   - PRIVACY.md has a row per switch with hosts, trigger and fields, the hosts cell names no host outside the
//     set the design allows for the switch, and the run that records the hosts exists (in process, in the package
//     of the client that the switch starts);
//   - the binary offers none of the switches: once the help lists one, the test fails until the binary is traced;
//   - every Scan v0.2 command that needs no network runs in process with tripwires on the default HTTP transport
//     and the default resolver and trips neither, and the list says which of them the Linux egress job traces;
//   - a network import added to internal/scan/report fails rule R5 of the structure check on its base fixture.

// v02Switch is one row that Scan v0.2 adds to the table of network and execution switches of the design.
type v02Switch struct {
	name     string   // the flags, as the design names the row
	command  string   // the command cell of the row in PRIVACY.md
	allowed  []string // the host names the hosts cell may name: the host set of the design's row
	hosts    []string // what the hosts cell must say
	when     []string // what the cell "When" must say: the trigger
	fields   []string // what the cell "Fields sent" must say
	flags    []string // the flags of the switch; the binary offers none of them yet
	recorded string   // the file and the test that record the host set of the switch, "" for the job egress-enrolled
}

func v02Switches() []v02Switch {
	const introspect = "../../../internal/scan/introspect/egress_test.go"

	return []v02Switch{{
		name:     "--github-org, --github-repo",
		command:  "`secruna scan --github-org ORG`, `secruna scan --github-repo OWNER/REPO`",
		allowed:  []string{"api.github.com"},
		hosts:    []string{"`api.github.com`", "`--github-api-url https://HOST/api/v3`"},
		when:     []string{"`--github-org`", "`--github-repo`"},
		fields:   []string{"`Authorization`", "`POST /graphql`"},
		flags:    []string{"--github-org", "--github-repo", "--github-api-url"},
		recorded: "../../../internal/scan/github/egress_test.go TestOrganisationModeContactsOnlyTheConfiguredHost",
	}, {
		name:     "--mcp-introspect",
		command:  "`secruna scan --mcp-introspect`",
		hosts:    []string{"the host of each selected remote MCP server"},
		when:     []string{"`--mcp-introspect`", "redirect to another host is not followed"},
		fields:   []string{"`server/discover`", "`initialize`", "`tools/list`", "`DELETE`", "`GET /.well-known/oauth-protected-resource`"},
		flags:    []string{"--mcp-introspect", "--mcp-server", "--introspect-with-config-headers", "--allow-header-host"},
		recorded: introspect + " TestIntrospectionContactsOnlyTheSelectedServers",
	}, {
		name:     "--mcp-introspect --allow-exec",
		command:  "`secruna scan --mcp-introspect --allow-exec`",
		hosts:    []string{"none from `secruna`", "image registries", "(#introspection-with---allow-exec)"},
		when:     []string{"`--allow-exec`", "`--network none`", "without `--sandbox-network bridge` it is not started", "keeps `--network none`"},
		fields:   []string{"standard input", "container runtime"},
		flags:    []string{"--allow-exec", "--sandbox-network"},
		recorded: introspect + " TestAllowExecOpensNoConnectionFromScan",
	}, {
		name:    "--upload",
		command: "`secruna scan --upload`",
		hosts:   []string{"configured Control origin"},
		when:    []string{"`--upload`", "enrolled device"},
		fields:  []string{"`POST /v1/device/scans`", "upload projection"},
		// --upload is a flag of the binary: the traced suite runs it on a device that is not enrolled, and the
		// job egress-enrolled records the connections of a scan on an enrolled one (enrolledJob).
	}}
}

// v02Unoffered are the other flags of Scan v0.2 that the binary does not offer yet. They need no network; once
// one is offered, it needs a traced case (the driver refuses a scan flag without one) and a place in v02Offline.
func v02Unoffered() []string { return []string{"--emit-policy", "--write-lock", "--verify-lock"} }

var hostName = regexp.MustCompile("`([a-z0-9][a-z0-9.-]*\\.[a-z]{2,})`")

// v02Rows returns what the host table of doc lacks for the switches of Scan v0.2: one row per switch whose cells
// name the hosts, the trigger and the fields, and whose hosts cell names no host outside the allowed set. While
// offered is false, a row must not be one of the traced binary (component `secruna`): the traced suite has no case
// for it and would refuse its hosts.
func v02Rows(doc string, offered bool) []string {
	var bad []string

	for _, s := range v02Switches() {
		var rows [][]string

		for _, line := range strings.Split(doc, "\n") {
			if cols := strings.Split(line, "|"); len(cols) == 7 && strings.TrimSpace(cols[2]) == s.command {
				rows = append(rows, cols)
			}
		}

		if len(rows) != 1 {
			bad = append(bad, fmt.Sprintf("%s: %d rows of the host table have the command cell %s, want 1", s.name, len(rows), s.command))
			continue
		}

		for cell, wants := range map[int][]string{3: s.hosts, 4: s.when, 5: s.fields} {
			for _, want := range wants {
				if !strings.Contains(rows[0][cell], want) {
					bad = append(bad, fmt.Sprintf("%s: the cell %q lacks %s", s.name, []string{3: "Hosts contacted", 4: "When", 5: "Fields sent"}[cell], want))
				}
			}
		}

		for _, m := range hostName.FindAllStringSubmatch(rows[0][3], -1) {
			if !slices.Contains(s.allowed, m[1]) {
				bad = append(bad, fmt.Sprintf("%s: the hosts cell names %s, which is outside the host set of the switch", s.name, m[1]))
			}
		}

		if !offered && strings.TrimSpace(rows[0][1]) == "`secruna`" {
			bad = append(bad, fmt.Sprintf("%s: the row is one of the traced binary (component `secruna`): the traced suite has no case for it", s.name))
		}
	}

	return bad
}

// enrolledJob returns what the job egress-enrolled of the workflow lacks: the traced scans of an enrolled device,
// with and without the upload, its traced hook calls, one decided locally and one routed to approvers, with the log
// records that prove those decisions, and the comparisons that fail on an address other than the Control origin of the
// fixture. It reads the text of the job; the job itself runs on Linux in CI only.
func enrolledJob(workflow string) []string {
	_, job, found := strings.Cut(workflow, "\n  egress-enrolled:\n")
	if !found {
		return []string{"ci.yml has no job egress-enrolled"}
	}

	if end := regexp.MustCompile(`(?m)^ {2}[a-z]`).FindStringIndex(job); end != nil {
		job = job[:end[0]]
	}

	var lines []string
	for line := range strings.Lines(job) {
		lines = append(lines, strings.TrimSpace(line))
	}

	var bad []string

	for _, want := range []string{
		"trace automatic", "trace no-upload --no-upload", "trace staged --staged", "trace setting-off",
		`grep -qE 'AF_INET6?' "$h/automatic.trace"`,
		`if grep -E 'AF_INET6?' "$h/automatic.trace" | grep -vF 'sin_port=htons(8443), sin_addr=inet_addr("127.0.0.1")'; then`,
		"for name in no-upload staged setting-off hook-local; do",
		"hook hook-local 'git status'", "hook hook-approvers 'npm install left-pad'",
		`grep -qE 'AF_INET6?' "$h/hook-approvers.trace"`,
		`if grep -E 'AF_INET6?' "$h/hook-approvers.trace" | grep -vF 'sin_port=htons(8443), sin_addr=inet_addr("127.0.0.1")'; then`,
		`grep -hF '"decision":"auto"' "$h"/.secruna/events/*.jsonl | grep -qF '"native_event":"PreToolUse"'`,
		`grep -hF '"route":"approvers:release"' "$h"/.secruna/events/*.jsonl | grep -qF '"resolution":"unreachable_denied"'`,
	} {
		if !slices.Contains(lines, want) {
			bad = append(bad, "the job egress-enrolled lacks the line "+want)
		}
	}

	return bad
}

// registries returns the registry hosts of the image list of the package launchers.
func registries(t *testing.T) []string {
	t.Helper()

	var hosts []string

	for _, value := range imageEntries(t) {
		_, image, ok := strings.Cut(value, " ")
		host, _, slash := strings.Cut(image, "/")

		if !ok || !slash || !strings.Contains(host, ".") {
			t.Fatalf("image list entry %q: no registry host", value)
		}

		hosts = append(hosts, host)
	}

	slices.Sort(hosts)

	if hosts = slices.Compact(hosts); len(hosts) < 2 {
		t.Fatalf("image list: registries %v", hosts)
	}

	return hosts
}

// unpinnedClaim returns what doc states against the image list: while the section on --allow-exec says that
// the shipped list pins no image, no entry may carry a digest (an entry with one is used, and its server started).
func unpinnedClaim(doc string, entries []string) []string {
	if !strings.Contains(doc, "The shipped list pins no image yet") {
		return nil
	}

	var bad []string

	for _, e := range entries {
		if strings.Contains(e, "@sha256:") {
			bad = append(bad, fmt.Sprintf("the section on --allow-exec says the shipped list pins no image, but the entry %q carries a digest", e))
		}
	}

	return bad
}

// imageEntries returns the values of the image list of the package launchers, "<launcher> <image>".
func imageEntries(t *testing.T) []string {
	t.Helper()

	raw, err := os.ReadFile("../../../rules/data/introspect_images.yaml")
	if err != nil {
		t.Fatal(err)
	}

	var list struct {
		Entries []struct {
			Value string `yaml:"value"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}

	values := make([]string, 0, len(list.Entries))
	for _, e := range list.Entries {
		values = append(values, e.Value)
	}

	if len(values) == 0 {
		t.Fatal("image list: no entry")
	}

	return values
}

// registrySection returns what the section "Introspection with --allow-exec" of doc lacks: the section itself,
// the statement of who contacts the registries, and each registry of the shipped image list.
func registrySection(doc string, hosts []string) []string {
	_, section, found := strings.Cut(doc, "\n### Introspection with `--allow-exec`\n")
	if !found {
		return []string{"PRIVACY.md has no section \"Introspection with `--allow-exec`\""}
	}

	section, _, _ = strings.Cut(section, "\n#")

	var bad []string

	for _, want := range append([]string{"container runtime", "`docker`", "`podman`", "`--sandbox-network bridge`"}, hosts...) {
		if !strings.Contains(section, want) && !strings.Contains(section, "`"+want+"`") {
			bad = append(bad, "the section \"Introspection with `--allow-exec`\" lacks "+want)
		}
	}

	return bad
}

// scanHelpFlags returns the flags that the real `secruna scan --help` lists.
func scanHelpFlags(t *testing.T) []string {
	t.Helper()

	var out, errOut bytes.Buffer
	if code := cli.Run(t.Context(), []string{"scan", "--help"}, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"}); code != 0 {
		t.Fatalf("secruna scan --help: exit %d", code)
	}

	_, flags, err := parseHelp(out.String() + errOut.String())
	if err != nil || len(flags) < 10 {
		t.Fatalf("secruna scan --help: %d flags, error %v", len(flags), err)
	}

	return flags
}

// TestScanV02PrivacyRows is the documentation half of the egress check of Scan v0.2 (NFR-0.1): PRIVACY.md has a
// row for organisation mode, for introspection, for introspection with --allow-exec and for --upload, with hosts,
// trigger and fields; no row names a host outside the set of its switch; the section on --allow-exec names the
// registries of the shipped image list; the table still parses for the traced suite; and each run that records a
// host set exists. That holds while the binary offers none of the switches and none of the other Scan v0.2 flags,
// which the real help shows. Once the help lists one, this test fails: the switch then needs a traced case.
func TestScanV02PrivacyRows(t *testing.T) {
	raw, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}

	doc := string(raw)
	problems := append(v02Rows(doc, false), registrySection(doc, registries(t))...)
	for _, p := range append(problems, unpinnedClaim(doc, imageEntries(t))...) {
		t.Errorf("PRIVACY.md: %s", p)
	}

	if _, err := parsePrivacy(doc); err != nil {
		t.Fatalf("PRIVACY.md no longer parses for the traced suite: %v", err)
	}

	offered := scanHelpFlags(t)

	for _, s := range v02Switches() {
		for _, f := range s.flags {
			if slices.Contains(offered, f) {
				t.Errorf("secruna scan now offers %s: trace the binary behind the recording proxy and make the row of %s a row of `secruna`", f, s.name)
			}
		}

		if s.recorded == "" {
			workflow, err := os.ReadFile("../../../.github/workflows/ci.yml")
			if err != nil {
				t.Fatal(err)
			}

			for _, p := range enrolledJob(string(workflow)) {
				t.Errorf("%s: %s", s.name, p)
			}

			t.Logf("egress v0.2: %s: host set recorded by the job egress-enrolled: the Control origin; none on a device that is not enrolled", s.name)

			continue
		}

		file, test, _ := strings.Cut(s.recorded, " ")

		src, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(src), "\nfunc "+test+"(t *testing.T) {\n") {
			t.Errorf("%s: the run that records its host set, %s of %s, does not exist (%v)", s.name, test, file, err)
		}

		t.Logf("egress v0.2: %s: host set recorded in process by %s", s.name, test)
	}

	for _, f := range v02Unoffered() {
		if slices.Contains(offered, f) {
			t.Errorf("secruna scan now offers %s: add its run to the commands that need no network", f)
		}
	}

	// --upload is offered: the traced suite must keep its cases, which are refused before any request.
	commands, err := cases("scan")
	if err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(commands, func(inv invocation) bool {
		return slices.Contains(inv.args, "--upload") && inv.code == 2 && inv.await == "--upload needs an enrolled device"
	}) {
		t.Error("the traced suite has no case for scan --upload on a device that is not enrolled")
	}
}

// TestEnrolledJobCheckCanFail is the negative control of the check on the job that records the host of --upload: a
// workflow without the job, with a traced scan or the host comparison removed, commented out or moved to another
// job does not pass.
func TestEnrolledJobCheckCanFail(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}

	workflow := strings.ReplaceAll(string(raw), "\r\n", "\n")

	for name, tc := range map[string]struct{ old, replacement, want string }{
		"no job":                       {"\n  egress-enrolled:\n", "\n  another:\n", "no job egress-enrolled"},
		"no automatic scan":            {"          trace automatic\n", "", "lacks the line trace automatic"},
		"a scan in a comment":          {"          trace staged --staged\n", "          # trace staged --staged\n", "lacks the line trace staged --staged"},
		"another address":              {`inet_addr("127.0.0.1")'; then`, `inet_addr("127.0.0.2")'; then`, `lacks the line if grep -E 'AF_INET6?' "$h/automatic.trace"`},
		"no approver-routed hook call": {"          hook hook-approvers 'npm install left-pad'\n", "", "lacks the line hook hook-approvers"},
		"a local hook call that may connect": {
			"staged setting-off hook-local; do", "staged setting-off; do", "lacks the line for name in no-upload staged setting-off hook-local; do",
		},
		"another address of the hook": {
			`"$h/hook-approvers.trace" | grep -vF 'sin_port=htons(8443), sin_addr=inet_addr("127.0.0.1")'`,
			`"$h/hook-approvers.trace" | grep -vF 'sin_addr=inet_addr'`, `lacks the line if grep -E 'AF_INET6?' "$h/hook-approvers.trace"`,
		},
		"a hook that never asked Control": {`'"resolution":"unreachable_denied"'`, `'"resolution":'`, `lacks the line grep -hF '"route":"approvers:release"'`},
		"a scan in another job":           {"          trace setting-off\n", "\n  another:\n          trace setting-off\n", "lacks the line trace setting-off"},
	} {
		broken := strings.Replace(workflow, tc.old, tc.replacement, 1)
		if broken == workflow {
			t.Errorf("%s: the control did not alter ci.yml", name)
		}

		if bad := strings.Join(enrolledJob(broken), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}
}

// TestScanV02PrivacyRowsCanFail is the negative control of the row check: a table without a row, with a row
// twice, with a host outside the set of the switch, without a trigger or a field, or with the row as one of the
// traced binary does not pass, and neither does a document without the registry section or without a registry.
func TestScanV02PrivacyRowsCanFail(t *testing.T) {
	t.Parallel()

	row := func(s v02Switch) string {
		return "| `secruna` (Scan v0.2) | " + s.command + " | " + strings.Join(s.hosts, ", ") + " | " + strings.Join(s.when, ", ") + " | " + strings.Join(s.fields, ", ") + " |\n"
	}

	var doc string
	for _, s := range v02Switches() {
		doc += row(s)
	}

	if bad := v02Rows(doc, false); len(bad) != 0 {
		t.Fatalf("the complete rows: %q, want nothing", bad)
	}

	introspect := v02Switches()[1]

	for name, tc := range map[string]struct{ doc, want string }{
		"no row":            {strings.Replace(doc, row(introspect), "", 1), "--mcp-introspect: 0 rows"},
		"the row twice":     {doc + row(introspect), "--mcp-introspect: 2 rows"},
		"another host":      {strings.Replace(doc, "the host of each selected remote MCP server", "the host of each selected remote MCP server, `telemetry.example.com`", 1), "names telemetry.example.com"},
		"another API host":  {strings.Replace(doc, "`api.github.com`", "`api.github.com`, `uploads.example.com`", 1), "names uploads.example.com"},
		"no trigger":        {strings.ReplaceAll(doc, "`--network none`", ""), "\"When\" lacks `--network none`"},
		"launcher started":  {strings.Replace(doc, "without `--sandbox-network bridge` it is not started", "", 1), "lacks without `--sandbox-network bridge` it is not started"},
		"no field":          {strings.Replace(doc, "`tools/list`", "", 1), "\"Fields sent\" lacks `tools/list`"},
		"no upload host":    {strings.Replace(doc, "configured Control origin", "none", 1), "--upload: the cell \"Hosts contacted\" lacks"},
		"the traced binary": {strings.Replace(doc, "| `secruna` (Scan v0.2) | `secruna scan --mcp-introspect` |", "| `secruna` | `secruna scan --mcp-introspect` |", 1), "traced suite has no case"},
	} {
		if bad := strings.Join(v02Rows(tc.doc, false), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}

	const section = "\n### Introspection with `--allow-exec`\n\nThe container runtime (`docker` or `podman`) pulls from `docker.io` and `ghcr.io`; `--sandbox-network bridge`.\n"

	hosts := []string{"docker.io", "ghcr.io"}
	if bad := registrySection(section, hosts); len(bad) != 0 {
		t.Fatalf("the complete section: %q, want nothing", bad)
	}

	for name, tc := range map[string]struct{ doc, want string }{
		"no section":         {"\n### Introspection\n", "has no section"},
		"no registry":        {strings.Replace(section, "`ghcr.io`", "another registry", 1), "lacks ghcr.io"},
		"registry elsewhere": {strings.Replace(section, " and `ghcr.io`", "", 1) + "\n## Other\n\n`ghcr.io`\n", "lacks ghcr.io"},
		"no runtime":         {strings.Replace(section, "`podman`", "another", 1), "lacks `podman`"},
	} {
		if bad := strings.Join(registrySection(tc.doc, hosts), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: the check reported %q, want %q", name, bad, tc.want)
		}
	}

	const claim = "The shipped list pins no image yet, so no such server is started."

	unpinned := []string{"npx docker.io/library/node:22-alpine", "uvx ghcr.io/astral-sh/uv:python3.13-alpine"}
	pinned := append(slices.Clone(unpinned), "bunx docker.io/oven/bun@sha256:"+strings.Repeat("0", 64))

	if bad := unpinnedClaim(claim, unpinned); len(bad) != 0 {
		t.Errorf("an unpinned list with the claim: %q, want nothing", bad)
	}

	if bad := unpinnedClaim("The list pins images.", pinned); len(bad) != 0 {
		t.Errorf("a pinned list without the claim: %q, want nothing", bad)
	}

	if bad := strings.Join(unpinnedClaim(claim, pinned), "\n"); !strings.Contains(bad, `"bunx docker.io/oven/bun@sha256:`) {
		t.Errorf("a pinned entry with the claim: the check reported %q", bad)
	}
}

// v02Command is one Scan v0.2 command that needs no network: the invocation that the in-process run makes, and
// the invocation of the traced suite (key and arguments in cases) that the Linux egress job runs under strace
// in an empty network namespace. traced is "" when the traced suite has no case for it.
type v02Command struct {
	name       string
	args       []string
	code       int
	want       string // in the output of the command
	traced     string
	tracedArgs []string
	note       string // what the traced case does not cover
}

// v02Offline lists the commands in run order: a later one reads what an earlier one wrote.
func v02Offline() []v02Command {
	scan := func(tree string, flags ...string) []string {
		return append([]string{"scan", tree, "--fail-on", "none", "--today", "2026-11-26"}, flags...)
	}

	return []v02Command{
		{name: "scan (the result that the next commands read)", args: scan("repo", "--output", "json=result.json"), traced: "scan", tracedArgs: []string{"json=result.json"}},
		{name: "scan --compare", args: scan("repo", "--compare", "result.json", "--format", "md"), want: "## Changes since", traced: "scan", tracedArgs: []string{"--compare", "result.json"}},
		{name: "scan --compare --fail-on-new", args: scan("repo", "--compare", "result.json", "--fail-on-new"), traced: "scan", tracedArgs: []string{"--compare", "result.json", "--fail-on-new"}},
		{name: "scan with a custom rule", args: scan("custom", "--output", "json"), want: `"rule_id": "ACME-001"`, note: "the traced suite scans no tree with a custom rule"},
		{name: "scan with a custom rule, to a file", args: scan("custom", "--output", "json=custom.json")},
		{name: "report --format md", args: []string{"report", "--format", "md", "result.json"}, want: "# Secruna Scan report", traced: "report", tracedArgs: []string{"report", "--format", "md"}, note: "the traced case is the refusal of an input that is no result"},
		{name: "report --format md -o", args: []string{"report", "--format", "md", "-o", "report.md", "custom.json"}},
		{name: "report merge", args: []string{"report", "merge", "result.json", "custom.json", "-o", "merged.json"}, traced: "report merge", tracedArgs: []string{"report", "merge"}, note: "the traced case is the refusal of an input that is no result"},
		{name: "report --format md of a merged result", args: []string{"report", "--format", "md", "merged.json"}, want: "# Secruna Scan report"},
		// PATH holds no Typst here, so this is the refusal before the render. The render is traced, Typst
		// included, by TestReportPDFOffline in the job that installs Typst.
		{name: "report --format pdf", args: []string{"report", "--format", "pdf", "result.json"}, code: 2, want: "Typst is not available", note: "the render is traced by TestReportPDFOffline"},
		{name: "rules test", args: []string{"rules", "test", "rules/pass"}, want: "1 cases passed", traced: "rules test", tracedArgs: []string{"rules", "test", "rules/pass"}},
		{name: "rules test, a failing case", args: []string{"rules", "test", "rules/fail"}, code: 1, want: "FAIL ACME-001/tn-1-public", traced: "rules test", tracedArgs: []string{"rules", "test", "rules/fail"}},
	}
}

// subset reports whether every element of want is in have.
func subset(want, have []string) bool {
	return !slices.ContainsFunc(want, func(w string) bool { return !slices.Contains(have, w) })
}

// tripwires replaces, until the test ends, http.DefaultTransport and net.DefaultResolver with ones that count
// and refuse, and returns the count: every request of a client without a transport of its own and every look-up
// of a host name by a dialer without a resolver of its own. It first proves that it counts a dial and a request,
// so that zero afterwards is not the zero of a watch that sees nothing. It does not see a dial of an IP address,
// a client with its own resolver or dialer, or a child process: those are what strace in the Linux egress job is
// for. It panics in a parallel test.
func tripwires(t *testing.T) *atomic.Int64 {
	t.Helper()

	var count atomic.Int64

	t.Setenv("SECRUNA_TEST_TRIPWIRES", "1") // nothing reads it: Setenv panics in a parallel test

	transport, resolver := http.DefaultTransport, net.DefaultResolver
	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = transport, resolver })

	refused := errors.New("egress test: refused")
	http.DefaultTransport = controlRecorder(func(*http.Request) (*http.Response, error) {
		count.Add(1)
		return nil, refused
	})
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		count.Add(1)
		return nil, refused
	}}

	leak(t.Context(), "dial")

	dialed := count.Load()

	leak(t.Context(), "request")

	if dialed == 0 || count.Load() == dialed {
		t.Fatal("the tripwires are blind")
	}

	count.Store(0)

	return &count
}

// leak does what a command that needs no network must never do: it dials a host by name, or sends a request
// with the default HTTP client. Behind the tripwires both are refused.
func leak(ctx context.Context, how string) {
	if how == "dial" {
		if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", "egress-control.example.com:443"); err == nil {
			_ = conn.Close()
		}

		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://egress-control.example.com/", nil)
	if err != nil {
		return
	}

	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

// offlineFixture is the fixture of the traced suite with a second repository that holds a custom rule and an
// MCP server the rule reports. The process moves into it, with the home and PATH of an empty machine.
func offlineFixture(t *testing.T) {
	t.Helper()

	dir := t.TempDir()
	if err := fixture(t.Context(), dir); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string]string{
		"custom/.git/HEAD":                    "ref: refs/heads/main\n",
		"custom/.mcp.json":                    internalMCP,
		"custom/.secruna/rules/ACME-001.yaml": customRule,
		"empty/keep":                          "",
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Chdir(dir)
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("SECRUNA_HOME", filepath.Join(dir, "home", ".secruna"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("PATH", filepath.Join(dir, "empty"))
}

// runOffline runs the commands in process behind the tripwires and returns one line per command, or the first
// problem: another exit code, a missing output, or a tripped wire. during runs inside each command's watch.
func runOffline(t *testing.T, commands []v02Command, during func()) ([]string, error) {
	t.Helper()

	count := tripwires(t)

	var lines []string

	for _, c := range commands {
		var out, errOut bytes.Buffer

		code := cli.Run(t.Context(), c.args, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
		if during != nil {
			during()
		}

		name := "secruna " + strings.Join(c.args, " ")

		switch {
		case code != c.code:
			return lines, fmt.Errorf("%s: exit %d, want %d: %s", name, code, c.code, errOut.String())
		case !strings.Contains(out.String()+errOut.String(), c.want):
			return lines, fmt.Errorf("%s: the output lacks %q", name, c.want)
		case count.Load() != 0:
			return lines, fmt.Errorf("%s: %d requests through the default transport or name look-ups", name, count.Load())
		}

		lines = append(lines, name+": 0 requests through the default transport, 0 name look-ups (in process)")
	}

	return lines, nil
}

// TestScanV02OfflineCommands (NFR-1.4, NFR-2.4): every Scan v0.2 command that needs no network (scan with
// --compare and with a custom rule, report --format md and pdf, report merge, rules test) runs in process on
// the fixture of the traced suite, does what it is run for, and sends no request through the default transport
// and looks up no name. For each command the list names the case of the traced suite that the Linux egress job
// runs under strace in an empty network namespace, or says that there is none; a named case that the traced
// suite has lost fails the test. Not parallel: the tripwires replace process-wide values and the process
// changes its directory.
func TestScanV02OfflineCommands(t *testing.T) {
	offlineFixture(t)

	lines, err := runOffline(t, v02Offline(), nil)
	if err != nil {
		t.Fatal(err)
	}

	for i, c := range v02Offline() {
		traced := "not traced by the Linux egress job"

		if c.traced != "" {
			commands, err := cases(c.traced)
			if err != nil {
				t.Fatal(err)
			}

			at := slices.IndexFunc(commands, func(inv invocation) bool { return subset(c.tracedArgs, inv.args) })
			if at < 0 {
				t.Errorf("%s: the traced suite has no case of %q with %q", c.name, c.traced, c.tracedArgs)
				continue
			}

			traced = "traced by the Linux egress job as: secruna " + strings.Join(commands[at].args, " ")
		}

		if c.note != "" {
			traced += " (" + c.note + ")"
		}

		t.Logf("egress v0.2: %s; %s", lines[i], traced)
	}

	for _, name := range []string{"report.md", "merged.json"} {
		if info, err := os.Stat(name); err != nil || info.Size() == 0 {
			t.Errorf("%s was not written: %v", name, err)
		}
	}
}

// TestTripwiresRefuseAParallelTest: the tripwires replace process-wide values, so a parallel test that sets them
// panics before it replaces anything.
func TestTripwiresRefuseAParallelTest(t *testing.T) {
	t.Parallel()

	transport, resolver := http.DefaultTransport, net.DefaultResolver

	defer func() {
		if recover() == nil {
			t.Error("the tripwires were set in a parallel test")
		}

		if http.DefaultTransport != transport || net.DefaultResolver != resolver {
			t.Error("the tripwires replaced a process-wide value before the refusal")
		}
	}()

	tripwires(t)
}

// TestScanV02OfflineCommandsCanFail is the negative control of the in-process run: a command during which a
// host name is dialled or a request is sent with the default client fails the run, naming the command; so does
// a command that ends with another exit code or without its output.
func TestScanV02OfflineCommandsCanFail(t *testing.T) {
	offlineFixture(t)

	first := v02Offline()[:1]

	for _, how := range []string{"dial", "request"} {
		lines, err := runOffline(t, first, func() { leak(t.Context(), how) })
		if err == nil || len(lines) != 0 || !strings.Contains(err.Error(), "secruna scan repo") || !strings.Contains(err.Error(), "requests through the default transport or name look-ups") {
			t.Errorf("a %s during the command: lines %q, error %v", how, lines, err)
		}
	}

	for name, c := range map[string]v02Command{
		"another exit code": {args: []string{"report", "--format", "md", "repo"}, code: 0},
		"no output":         {args: []string{"rules", "test", "rules/pass"}, want: "2 cases passed"},
	} {
		if _, err := runOffline(t, []v02Command{c}, nil); err == nil {
			t.Errorf("%s: the run passed", name)
		}
	}
}

// r5Fixture unpacks the clean base fixture of the structure check (structure/testdata/base.txtar: one small
// module that takes each route to the network that R4 and R5 allow) into a new git work tree, adds the files of
// extra, and returns the tree. It is a few files, so the structure check runs on it in seconds, not on a copy of
// the whole repository.
func r5Fixture(t *testing.T, extra map[string]string) string {
	t.Helper()

	data, err := os.ReadFile("../structure/testdata/base.txtar")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()

	tree, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = tree.Close() }()

	files := map[string]string{}

	_, body, _ := strings.Cut("\n"+strings.ReplaceAll(string(data), "\r\n", "\n"), "\n-- ")
	for entry := range strings.SplitSeq(body, "\n-- ") {
		file, content, _ := strings.Cut(entry, " --")
		files[file] = strings.Trim(content, "\n") + "\n"
	}

	maps.Copy(files, extra)

	for _, file := range slices.Sorted(maps.Keys(files)) {
		path := filepath.FromSlash(file)
		if err := errors.Join(tree.MkdirAll(filepath.Dir(path), 0o750), tree.WriteFile(path, []byte(files[file]), 0o600)); err != nil {
			t.Fatalf("base.txtar: %v", err)
		}
	}

	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")

		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}

	return dir
}

// TestR5NetworkImportInScanReportFailsTheStructureCheck is the static half of the offline commands (NFR-1.4,
// NFR-2.4): rule R5 of the structure check that make lint runs (the real tree is checked there). On the base
// fixture of the structure check with internal/scan/report added, which renders every report and the PDF, R5
// holds; the same import _ "net/http" in internal/scan/introspect, one of the three packages the rule exempts,
// does not fail it; in internal/scan/report it fails the check with an R5 line naming the import.
func TestR5NetworkImportInScanReportFailsTheStructureCheck(t *testing.T) {
	t.Parallel()

	const report = rootModule + "/internal/scan/report"

	probe := func(pkg string) string { return "package " + pkg + "\n\nimport _ \"net/http\"\n" }
	clean := map[string]string{
		"internal/scan/report/report.go":     "package report\n",
		"internal/scan/report/safewriter.go": "package report\n",
	}

	for _, tc := range []struct {
		name  string
		extra map[string]string
		fails bool
	}{
		{"clean", clean, false},
		{"exempt", map[string]string{"internal/scan/introspect/zz_r5_probe.go": probe("introspect")}, false},
		{"report", map[string]string{"internal/scan/report/zz_r5_probe.go": probe("report")}, true},
	} {
		extra := maps.Clone(clean)
		maps.Copy(extra, tc.extra)

		code, out := structureCheck(t, r5Fixture(t, extra))

		switch {
		case !tc.fails && !hasPrefixLine(out, "R5: ok, "):
			t.Errorf("%s: R5 does not hold (exit %d):\n%s", tc.name, code, out)
		case tc.fails && (code != kit.ExitViolation || !hasPrefixLine(out, "R5: "+report+" -> net/http on ") || !hasPrefixLine(out, "R5: FAIL, ")):
			t.Errorf("import _ \"net/http\" in %s: exit %d, want 1 and an R5 line naming the import:\n%s", report, code, out)
		}

		for line := range strings.Lines(out) {
			if strings.HasPrefix(line, "R5: ") {
				t.Logf("structure check on the base fixture, %s, exit %d: %s", tc.name, code, strings.TrimSpace(line))
			}
		}
	}
}
