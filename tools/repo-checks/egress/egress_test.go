// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestPrivacyCommands(t *testing.T) {
	t.Parallel()
	const doc = "| `secruna` | `secruna scan` | none | — | — |\n| `secruna` | `secruna feed update` | `example.com`, `asset.example.com` | explicit | GET |\n"
	rows, err := parsePrivacy(doc)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"example.com", "asset.example.com"}, rows["feed update"]); diff != "" {
		t.Fatal(diff)
	}
	if err := documented(rows, "scan"); err != nil {
		t.Fatal(err)
	}
	delete(rows, "scan")
	if err := documented(rows, "scan"); err == nil || !strings.Contains(err.Error(), "command not documented: scan") {
		t.Fatalf("removed row: %v", err)
	}
	// The catch-all row keeps its "contacts no host" statement machine-read;
	// it never documents a command that help discovery finds.
	rows, err = parsePrivacy(doc + "| `secruna` | " + otherInvocations + " | none | — | — |\n")
	if err != nil {
		t.Fatal(err)
	}
	if hosts, ok := rows[otherInvocations]; !ok || hosts != nil {
		t.Fatalf("catch-all row: %v %v", hosts, ok)
	}
	for _, bad := range []string{"", strings.ReplaceAll(doc, "none", "unknown"), doc + doc, strings.Repeat("x", inputLimit+1), doc + "| `secruna` | every other invocation | none | — | — |\n"} {
		if _, err := parsePrivacy(bad); err == nil {
			t.Fatal("invalid privacy accepted")
		}
	}
}

func TestTraceNegativeControls(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, trace, proxy, want string }{
		{"clean", "12 +++ exited with 0 +++\n", "", ""},
		{"ipv4", `12 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH` + "\n12 +++ exited with 0 +++\n", "", "192.0.2.1"},
		{"ipv6 DNS", `12 connect(3, {sa_family=AF_INET6, sin6_port=htons(53), inet_pton(AF_INET6, "::1", &sin6_addr)}, 28) = -1 ECONNREFUSED` + "\n12 +++ exited with 0 +++\n", "", "::1"},
		{"DNS send", `12 sendto(3, "private payload", 15, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.53")}, 16) = 15` + "\n12 +++ exited with 0 +++\n", "", "127.0.0.53"},
		{"DNS batch send", `12 sendmmsg(3, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, msg_iov=[{iov_base="private payload"}]}}], 1, 0) = 1` + "\n12 +++ exited with 0 +++\n", "", "192.0.2.53"},
		{"connected batch send", "12 sendmmsg(3, [{msg_hdr={msg_name=NULL}}], 1, 0) = 1\n12 +++ exited with 0 +++\n", "", "unparsed address"},
		{"batch send behind the proxy", `12 sendmmsg(3, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(1234), sin_addr=inet_addr("127.0.0.1")}}}], 1, 0) = 1` + "\n12 +++ exited with 0 +++\n", "127.0.0.1:1234", "127.0.0.1"},
		{"io_uring", "12 io_uring_setup(8, {flags=0, sq_thread_cpu=0, sq_thread_idle=0}) = 3\n12 +++ exited with 0 +++\n", "", "io_uring"},
		{"refused io_uring", "12 io_uring_setup(8, {flags=0}) = -1 EPERM (Operation not permitted)\n12 +++ exited with 0 +++\n", "127.0.0.1:1234", "io_uring"},
		{"connected send", "12 sendmsg(3, {msg_name=NULL}, 0) = 4\n12 +++ exited with 0 +++\n", "", "unparsed address"},
		{"resolver cache", `12 connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT` + "\n12 +++ exited with 0 +++\n", "", "AF_UNIX"},
		{"proxy", `12 connect(3, {sa_family=AF_INET, sin_port=htons(1234), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS` + "\n12 +++ exited with 2 +++\n", "127.0.0.1:1234", ""},
		{"proxy wrong port", `12 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}, 16) = 0` + "\n12 +++ exited with 2 +++\n", "127.0.0.1:1234", "127.0.0.1"},
		{"empty", "", "", "incomplete trace"},
		{"bad exit marker", "12 +++ exited with unknown +++\n", "", "unparsed trace"},
		{"resumed proxy", "12 connect(3, {sa_family=AF_INET, sin_port=htons(1234), sin_addr=inet_addr(\"127.0.0.1\")}, 16 <unfinished ...>\n12 <... connect resumed>) = -1 EINPROGRESS (Operation now in progress)\n12 +++ exited with 2 +++\n", "127.0.0.1:1234", ""},
		{"unfinished proxy", "12 connect(3, {sa_family=AF_INET, sin_port=htons(1234), sin_addr=inet_addr(\"127.0.0.1\")}, 16 <unfinished ...>\n12 +++ exited with 2 +++\n", "127.0.0.1:1234", "incomplete trace"},
		{"truncated", "12 connect(3, <unfinished ...>\n", "", "unparsed address"},
		{"unknown", "unrecognised\n12 +++ exited with 0 +++\n", "", "unparsed trace"},
		// strace 6.1 and 6.8 print this line, two spaces after the pid, for a
		// thread that exits while it enters a system call strace cannot name.
		{"undecoded unfinished", "12  ???( <unfinished ...>\n12 +++ exited with 0 +++\n", "", ""},
		{"undecoded unfinished, other thread", "12 connect(3, {sa_family=AF_UNIX, sun_path=\"/x\"}, 110) = 0\n13  ???( <unfinished ...>\n12 +++ exited with 0 +++\n", "", "AF_UNIX"},
		{"undecoded with arguments", "12  ???(3, 4) = 0\n12 +++ exited with 0 +++\n", "", "unparsed trace"},
		{"undecoded completed", "12  ???() = 0\n12 +++ exited with 0 +++\n", "", "unparsed trace"},
		{"undecoded without exit", "12  ???( <unfinished ...>\n", "", "incomplete trace"},
		{"bomb", strings.Repeat("x", inputLimit+1), "", "trace limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTrace(tc.trace, tc.proxy)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
			if strings.Contains(err.Error(), "private payload") {
				t.Fatal("payload disclosed")
			}
		})
	}
}

func TestProxyHostSet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		seen []string
		good bool
	}{
		{nil, false},
		{[]string{"example.com:443"}, true},
		{[]string{"example.com:443", "other.test:443"}, false},
		{[]string{"example.com:80"}, false},
		{[]string{"example.com.evil.test:443"}, false},
		{[]string{"example.com"}, false},
	} {
		if err := checkHosts(tc.seen, []string{"example.com"}); (err == nil) != tc.good {
			t.Fatalf("%v: %v", tc.seen, err)
		}
	}
}

func TestHelpCoverage(t *testing.T) {
	t.Parallel()
	// Cobra group headings, flags with digits, '_' or capitals, and flag names
	// inside descriptions or the long text, which are not definitions.
	help := "Use --legacy only in the long text.\nExit codes: see --fail-on.\n\nUsage:\n  secruna [command]\n\n" +
		"Available Commands:\n  feed  Feed commands\n  scan  Scan configuration\n\n" +
		"Guard Commands:\n  guard  Guard commands\n\nAdditional Commands:\n  report  Report commands\n\n" +
		"Flags:\n  -h, --help  help\n      --http2     run with --version and --other\n      --sarif_V2 string  second format\n      --today string date\n\n" +
		"Global Flags:\n      --x-9  global\n\nUse \"secruna [command] --help\" for more information about a command.\n"
	children, flags, err := parseHelp(help)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"feed", "scan", "guard", "report"}, children); diff != "" {
		t.Fatal(diff)
	}
	if diff := cmp.Diff([]string{"--help", "--http2", "--sarif_V2", "--today", "--x-9"}, flags); diff != "" {
		t.Fatal(diff)
	}
	for _, bad := range []string{
		"not help",
		"Usage:\n  secruna\n\nFlags:\n  an unparsed flag line\n",
		"Usage:\n  secruna\n\nFlags:\n      --bad!flag  text\n",
	} {
		if _, _, err := parseHelp(bad); err == nil {
			t.Fatalf("unparsed help accepted: %q", bad)
		}
	}
	if err := coveredFlags(flags, [][]string{{"scan", "--help"}}); err == nil {
		t.Fatal("new flag silently omitted")
	}
}

// Attach messages go to the shared stderr and would corrupt help output; -q
// suppresses them while keeping the exit lines that checkTrace requires.
func TestStraceArgv(t *testing.T) {
	t.Parallel()
	got := straceArgv("/bin/secruna", "/tmp/trace", []string{"scan", "--help"})
	want := []string{"-f", "-q", "-s", "256", "-o", "/tmp/trace", "-e", "trace=connect,sendto,sendmsg,sendmmsg,io_uring_setup,execve,execveat", "--", "/bin/secruna", "scan", "--help"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatal(diff)
	}
	if _, _, err := parseHelp("Usage:\n  secruna [command]\n\nAvailable Commands:\n  feed  Feed\nstrace: Process 12 attached\n  scan  Scan\n\n"); err == nil {
		t.Fatal("interleaved strace message accepted as help")
	}
}

// Negative control of the empty namespace: the outer worker must enter a new
// network namespace, and the inner check must reject the host's interfaces.
// CI adds the runtime half: the inner worker run on the host network fails.
func TestNamespaceIsolation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		euid   int
		prefix []string
	}{
		// Root must retain its filesystem privileges to traverse the hosted
		// runner's private checkout ancestors; a new user namespace loses them.
		{"sudo root", 0, []string{"unshare", "--net"}},
		{"unprivileged", 1001, []string{"unshare", "--net", "--map-root-user"}},
		{"unknown uid", -1, []string{"unshare", "--net", "--map-root-user"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv := namespaceArgv("/self", "/bin/secruna", "PRIVACY.md", tc.euid)
			want := append(tc.prefix, "sh", "-eu", "-c", `ip link set lo up; exec "$@"`, "egress", "/self", "egress", "-inside", "-binary", "/bin/secruna", "-privacy", "PRIVACY.md")
			if diff := cmp.Diff(want, argv); diff != "" {
				t.Fatal(diff)
			}
		})
	}
	lo := net.Interface{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	down := net.Interface{Index: 1, Name: "lo", Flags: net.FlagLoopback}
	eth := net.Interface{Index: 2, Name: "eth0", Flags: net.FlagUp}
	for _, tc := range []struct {
		name string
		set  []net.Interface
		good bool
	}{
		{"loopback only", []net.Interface{lo}, true},
		{"host network", []net.Interface{lo, eth}, false},
		{"loopback down", []net.Interface{down}, false},
		{"no interface", nil, false},
		{"other only", []net.Interface{eth}, false},
	} {
		if err := checkInterfaces(tc.set); (err == nil) != tc.good {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// A command that outlives its time limit is reported as stopped, whatever its
// exit code and trace say, and the outer worker outlasts the inner one, which
// has to end its traced command first.
func TestTraceTimeLimit(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	d := driver{binary: "/nonexistent", dir: t.TempDir(), out: &out, tracer: "false", timeout: time.Nanosecond}
	_, err := d.trace(context.Background(), invocation{args: []string{"version"}, code: 1}, "")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "secruna version: stopped before it ended") {
		t.Fatalf("got %v, want the time limit of secruna version", err)
	}
	if out.Len() != 0 {
		t.Fatalf("zero-connection line written: %s", out.String())
	}
	if inner, outer := suiteLimit(true), suiteLimit(false); outer <= inner {
		t.Fatalf("outer limit %s does not outlast the inner limit %s", outer, inner)
	}
}

// A trace left by an earlier invocation must never be judged for a later one
// whose tracer failed before writing its own. The tracer is replaced by
// false(1), which exits 1 without writing; the expected code is 1, so only
// the trace binding can reject the run.
func TestTraceIsFresh(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "trace"), []byte("12 +++ exited with 0 +++\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	d := driver{binary: "/nonexistent", dir: dir, out: &out, tracer: "false"}
	_, err := d.trace(context.Background(), invocation{args: []string{"version"}, code: 1}, "")
	if err == nil || !strings.Contains(err.Error(), "trace unavailable") {
		t.Fatalf("stale trace accepted: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("zero-connection line written: %s", out.String())
	}
}
