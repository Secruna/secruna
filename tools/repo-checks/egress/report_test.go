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

// traceReportPDF runs secruna report --format pdf on reportInput under strace -f, with only typstDir,
// /usr/bin and /bin on PATH, and returns the error of the trace: nil when the command wrote a PDF,
// Typst compile ran under the trace, and no process attempted a connection or a DNS lookup.
func traceReportPDF(t *testing.T, bin, typstDir string) error {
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

	if err := root.WriteFile("scan.json", input, 0o600); err != nil {
		t.Fatal(err)
	}

	scan, pdf, trace := filepath.Join(dir, "scan.json"), filepath.Join(dir, "report.pdf"), filepath.Join(dir, "trace")

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	argv := []string{
		"-f", "-q", "-s", "256", "-o", trace, "-e", reportTraceSyscalls, "--",
		bin, "report", "--format", "pdf", "-o", pdf, scan,
	}
	cmd := exec.CommandContext(ctx, "strace", argv...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + typstDir + ":/usr/bin:/bin", "HOME=" + filepath.Join(dir, "home"), "TMPDIR=" + filepath.Join(dir, "tmp"), "LC_ALL=C", "GODEBUG=netdns=go"}

	var output bytes.Buffer

	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secruna report --format pdf under strace: %w\n%s", err, output.String())
	}

	b, err := os.ReadFile(pdf)
	if err != nil {
		return fmt.Errorf("secruna report --format pdf wrote no PDF: %w", err)
	}

	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		return errors.New("secruna report --format pdf wrote a file that is no PDF")
	}

	text, err := readBounded(ctx, trace)
	if err != nil {
		return fmt.Errorf("trace unavailable: %w", err)
	}

	network, compiled := withoutExecutions(text)
	if !compiled {
		return errors.New("typst compile was not run under the trace")
	}

	return checkTrace(network, "")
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

	if err := traceReportPDF(t, buildSecruna(t), filepath.Dir(typstBin)); err != nil {
		t.Fatal(err)
	}

	t.Log("secruna report --format pdf: 0 connections, 0 DNS lookups (typst compile traced)")
}

// TestReportPDFOfflineNegativeControl is the test of the test: a typst on PATH that first connects to
// the documentation address 192.0.2.53 and then runs the real Typst must fail the trace, naming the
// address, although the PDF is still written.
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

	err = traceReportPDF(t, buildSecruna(t), leaky)
	if err == nil || !strings.Contains(err.Error(), "192.0.2.53") {
		t.Fatalf("a connection of the Typst subprocess was not detected: %v", err)
	}

	t.Logf("negative control detected: %v", err)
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

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
