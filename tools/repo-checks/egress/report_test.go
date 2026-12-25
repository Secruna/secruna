// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

// The tests of this file prove NFR-2.4 (PDF generation is offline) on Linux. TestReportPDFOffline and
// its negative control must run inside a network namespace whose only interface is an active loopback,
// with strace and Typst (0.14 or 0.15) on PATH and the Go module cache filled; anything else fails
// them. CI (job pdf of ci.yml) runs them so:
//
//	sudo unshare --net -- sh -c 'ip link set lo up && exec setpriv --reuid=UID --regid=GID --init-groups -- \
//	  env PATH=... HOME=... go test -tags integration -run ^TestReportPDFOffline ./tools/repo-checks/egress'

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// reportInput is a saved secruna.scan/v1 result with several units, the input of the PDF tests.
const reportInput = "../../../internal/scan/report/testdata/multi-client-result.json"

// reportTraceSyscalls is the strace filter of the report trace: every system call that opens a connection
// or sends a datagram to an address (a DNS query of the musl or glibc resolver goes through connect,
// sendto, sendmsg or sendmmsg), and the program executions that show typst compile ran under the trace.
const reportTraceSyscalls = "trace=connect,sendto,sendmsg,sendmmsg,execve,execveat"

// typstCompile matches the trace line of an execution of typst compile.
var typstCompile = regexp.MustCompile(`execve\("[^"]*/typst", \["[^"]*", "compile", `)

// withoutExecutions removes the program executions from a trace, which the report runs by design
// (Typst), and reports whether one of them was typst compile. The rest is the network trace.
func withoutExecutions(trace string) (string, bool) {
	var (
		network  []string
		compiled bool
	)

	for _, line := range strings.Split(trace, "\n") {
		if strings.Contains(line, "execve(") || strings.Contains(line, "execveat(") || strings.Contains(line, "execve resumed>") || strings.Contains(line, "execveat resumed>") {
			compiled = compiled || typstCompile.MatchString(line)
			continue
		}

		network = append(network, line)
	}

	return strings.Join(network, "\n"), compiled
}

// buildSecruna builds the CLI into a temporary directory with the Go command on PATH.
func buildSecruna(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	return bin
}

// reportRun is one traced invocation of secruna report --format pdf: its name and the flags it adds.
type reportRun struct {
	name  string
	flags []string
}

// reportPolicy is the policy file of the options run, written beside the scan result.
const reportPolicy = "version: 1\nname: own-policy\nmode: observe\n"

// reportRuns are the traced invocations: the plain command first, then one with every option.
func reportRuns() []reportRun {
	return []reportRun{
		{name: "plain"},
		{name: "every option", flags: []string{
			"--title", "Quarterly review", "--client-name", "Acme", "--assessor", "Alice", "--policy", "policy.yaml",
		}},
	}
}

// reportArgs is the command line of run, which reads scan and writes pdf.
func reportArgs(run reportRun, pdf, scan string) []string {
	return append(append([]string{"report", "--format", "pdf", "--output", pdf}, run.flags...), scan)
}

// traceReportPDF runs secruna report --format pdf on reportInput with the flags of run under strace -f,
// with only typstDir, /usr/bin and /bin on PATH and the policy file of the options run in the working
// directory. It returns the network trace (empty when none was taken) and the error of the trace: nil
// when the command wrote a PDF, Typst compile ran under the trace, and no process attempted a connection
// or a DNS lookup.
func traceReportPDF(t *testing.T, bin, typstDir string, run reportRun) (string, error) {
	t.Helper()

	dir := t.TempDir()
	for _, d := range []string{"home", "tmp"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	input, err := os.ReadFile(reportInput)
	if err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	for name, data := range map[string][]byte{"scan.json": input, "policy.yaml": []byte(reportPolicy)} {
		if err := root.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	scan, pdf, trace := filepath.Join(dir, "scan.json"), filepath.Join(dir, "report.pdf"), filepath.Join(dir, "trace")

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	argv := append([]string{"-f", "-q", "-s", "256", "-o", trace, "-e", reportTraceSyscalls, "--", bin}, reportArgs(run, pdf, scan)...)
	cmd := exec.CommandContext(ctx, "strace", argv...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + typstDir + ":/usr/bin:/bin", "HOME=" + filepath.Join(dir, "home"), "TMPDIR=" + filepath.Join(dir, "tmp"), "LC_ALL=C", "GODEBUG=netdns=go"}

	var output bytes.Buffer

	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("secruna report --format pdf under strace: %w\n%s", err, output.String())
	}

	b, err := os.ReadFile(pdf)
	if err != nil {
		return "", fmt.Errorf("secruna report --format pdf wrote no PDF: %w", err)
	}

	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		return "", errors.New("secruna report --format pdf wrote a file that is no PDF")
	}

	text, err := readBounded(ctx, trace)
	if err != nil {
		return "", fmt.Errorf("trace unavailable: %w", err)
	}

	network, compiled := withoutExecutions(text)
	if !compiled {
		return network, errors.New("typst compile was not run under the trace")
	}

	return network, checkTrace(network, "")
}

// requireNamespace fails the test outside a network namespace with only an active loopback, so that a
// clean trace is never taken on a host network.
func requireNamespace(t *testing.T) {
	t.Helper()

	if err := isolated(t.Context()); err != nil {
		t.Fatalf("run inside a network namespace with only loopback up: %v", err)
	}
}

// TestReportPDFOffline is NFR-2.4 for secruna report --format pdf: the command and the Typst processes
// it starts (version check, font check, compile) make zero connections and zero DNS lookups.
func TestReportPDFOffline(t *testing.T) {
	requireNamespace(t)

	typstBin, err := exec.LookPath("typst")
	if err != nil {
		t.Fatalf("typst is required on PATH: %v", err)
	}

	bin := buildSecruna(t)

	for _, run := range reportRuns() {
		if _, err := traceReportPDF(t, bin, filepath.Dir(typstBin), run); err != nil {
			t.Errorf("%s: %v", run.name, err)
			continue
		}

		t.Logf("secruna report --format pdf (%s): 0 connections, 0 DNS lookups (typst compile traced)", run.name)
	}
}

// TestReportPDFOfflineFlags: the traced runs use every flag that the help of secruna report lists, so a
// flag added later is not left out of the offline proof.
func TestReportPDFOfflineFlags(t *testing.T) {
	t.Parallel()

	help, err := exec.CommandContext(t.Context(), buildSecruna(t), "report", "--help").Output()
	if err != nil {
		t.Fatalf("secruna report --help: %v", err)
	}

	_, flags, err := parseHelp(string(help))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(flags, "--policy") {
		t.Fatalf("the help lists no --policy: %v", flags)
	}

	var runs [][]string
	for _, run := range reportRuns() {
		runs = append(runs, reportArgs(run, "r.pdf", "scan.json"))
	}

	if err := coveredFlags(flags, runs); err != nil {
		t.Error(err)
	}

	// Negative control: without the options run the check names a flag that is not traced.
	if err := coveredFlags(flags, runs[:1]); err == nil {
		t.Error("a trace of the plain run alone passes for every flag")
	}
}

// attempts returns, in trace order, the address named by every connection or DNS attempt of a network
// trace, so that a planted connection is found even when another attempt comes first (bash asks the
// AF_UNIX resolver cache before it opens /dev/tcp).
func attempts(network string) []string {
	const refusal = "connection or DNS attempt: "

	var found []string

	for _, line := range strings.Split(network, "\n") {
		if err := checkTrace(line+"\n1 +++ exited with 0 +++", ""); err != nil && strings.HasPrefix(err.Error(), refusal) {
			found = append(found, strings.TrimPrefix(err.Error(), refusal))
		}
	}

	return found
}

// TestReportPDFOfflineNegativeControl is the test of the test: a typst on PATH that first connects to
// the documentation address 192.0.2.53 and then runs the real Typst must fail the trace, and the planted
// address must be among the attempts of the trace, although the PDF is still written.
func TestReportPDFOfflineNegativeControl(t *testing.T) {
	requireNamespace(t)

	typstBin, err := exec.LookPath("typst")
	if err != nil {
		t.Fatalf("typst is required on PATH: %v", err)
	}

	leaky := t.TempDir()
	script := "#!/bin/bash\n(exec 3<>/dev/tcp/192.0.2.53/53) 2>/dev/null\nexec " + shellQuote(typstBin) + " \"$@\"\n"

	if err := os.WriteFile(filepath.Join(leaky, "typst"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	network, err := traceReportPDF(t, buildSecruna(t), leaky, reportRuns()[0])
	if err == nil {
		t.Fatal("a connection of the Typst subprocess was not detected")
	}

	found := attempts(network)
	if !slices.Contains(found, "192.0.2.53") {
		t.Fatalf("the planted connection to 192.0.2.53 is not in the trace: %v; attempts %q", err, found)
	}

	t.Logf("negative control detected: %v; attempts %q", err, found)
}

// TestReportPDFOfflineTraceFilter: the trace records every system call by which a process can reach a
// peer or a resolver, so that a DNS query sent without connect (musl sends with sendto, glibc may batch
// with sendmmsg) is in the trace.
func TestReportPDFOfflineTraceFilter(t *testing.T) {
	t.Parallel()

	traced := strings.Split(strings.TrimPrefix(reportTraceSyscalls, "trace="), ",")
	for _, call := range []string{"connect", "sendto", "sendmsg", "sendmmsg", "execve", "execveat"} {
		if !slices.Contains(traced, call) {
			t.Errorf("the report trace does not record %s: %s", call, reportTraceSyscalls)
		}
	}
}

// TestReportPDFOfflineTraceAnalysis: on recorded trace lines, a trace of the report with Typst version
// and compile runs and no connection passes; a connection of a Typst process, a resolver socket, a DNS
// query sent on an unconnected socket (sendto, sendmsg, sendmmsg; the musl resolver of the pinned Typst
// never calls connect), an unknown trace line and a trace without typst compile fail.
func TestReportPDFOfflineTraceAnalysis(t *testing.T) {
	t.Parallel()

	const (
		launch  = `1000 execve("/w/secruna", ["/w/secruna", "report", "--format", "pdf", "-o", "/w/r.pdf", "/w/scan.json"], 0x7ffd /* 5 vars */) = 0`
		version = `1001 execve("/opt/typst/typst", ["/opt/typst/typst", "--version"], 0x7ffd /* 3 vars */) = 0` + "\n1001 +++ exited with 0 +++"
		compile = `1002 execve("/opt/typst/typst", ["/opt/typst/typst", "compile", "--root", "/w/tmp/secruna-pdf-1"], 0x7ffd /* 3 vars */) = 0`
		end     = "1002 +++ exited with 0 +++\n1000 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=1002} ---\n1000 +++ exited with 0 +++"
	)

	traced := func(lines ...string) string {
		return strings.Join(append(append([]string{launch, version, compile}, lines...), end), "\n")
	}

	cases := []struct {
		name, trace, wantErr string
		compiled             bool
	}{
		{"clean", strings.Join([]string{launch, version, compile, end}, "\n"), "", true},
		{"connection of typst", traced(
			`1002 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, 16) = -1 ENETUNREACH (Network is unreachable)`,
		), "192.0.2.53", true},
		{"resolver socket", traced(
			`1002 connect(4, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)`,
		), "AF_UNIX", true},
		{"musl DNS query by sendto", traced(
			`1002 sendto(3, "\x4d\x2a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", 29, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is unreachable)`,
		), "192.0.2.1", true},
		{"DNS query by sendto over IPv6", traced(
			`1002 sendto(3, "\x4d\x2b\x01\x00", 4, MSG_NOSIGNAL, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::53", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH (Network is unreachable)`,
		), "2001:db8::53", true},
		{"DNS query by sendmsg", traced(
			`1002 sendmsg(3, {msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.2")}, msg_namelen=16, msg_iov=[{iov_base="\x4d\x2c", iov_len=2}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, MSG_NOSIGNAL) = -1 ENETUNREACH (Network is unreachable)`,
		), "192.0.2.2", true},
		{"DNS queries by sendmmsg", traced(
			`1002 sendmmsg(3, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.3")}, msg_namelen=16, msg_iov=[{iov_base="\x4d\x2d", iov_len=2}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=0}], 1, MSG_NOSIGNAL) = -1 ENETUNREACH (Network is unreachable)`,
		), "unparsed trace", true},
		{"unknown trace line", traced(`1002 sendfile(3, 4, NULL, 4096) = 4096`), "unparsed trace", true},
		// A process that a signal ends (strace writes no exit code) leaves a trace that is refused.
		{"killed process", strings.Join([]string{launch, version, compile, "1002 +++ killed by SIGKILL +++", "1000 +++ exited with 3 +++"}, "\n"), "unparsed trace", true},
		{"no compile", strings.Join([]string{launch, version, "1000 +++ exited with 0 +++"}, "\n"), "", false},
	}
	for _, tc := range cases {
		network, compiled := withoutExecutions(tc.trace)
		if compiled != tc.compiled {
			t.Errorf("%s: typst compile seen %t, want %t", tc.name, compiled, tc.compiled)
		}

		err := checkTrace(network, "")
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}

		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: error %v, want one naming %s", tc.name, err, tc.wantErr)
		}
	}
}

// TestReportPDFOfflineAttempts: the negative control matches the planted address, not the first refusal.
// On the trace of the leaky wrapper, where bash probes the AF_UNIX resolver cache before it connects to
// 192.0.2.53, the trace fails on the probe and the planted address is still found; a trace with the probe
// only, or with no attempt, does not yield it.
func TestReportPDFOfflineAttempts(t *testing.T) {
	t.Parallel()

	const (
		probe   = `1002 connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)`
		planted = `1002 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, 16) = -1 ENETUNREACH (Network is unreachable)`
		end     = "1002 +++ exited with 0 +++"
	)

	leaky := strings.Join([]string{probe, planted, end}, "\n")
	if err := checkTrace(leaky, ""); err == nil {
		t.Fatal("the trace of the leaky wrapper passed")
	}

	if found := attempts(leaky); !slices.Equal(found, []string{"AF_UNIX (possible resolver cache)", "192.0.2.53"}) {
		t.Errorf("attempts of the leaky trace %q, want the probe and 192.0.2.53 in order", found)
	}

	for name, trace := range map[string]string{"probe only": probe + "\n" + end, "no attempt": end, "empty": ""} {
		if found := attempts(trace); slices.Contains(found, "192.0.2.53") {
			t.Errorf("%s: attempts %q name 192.0.2.53", name, found)
		}
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
