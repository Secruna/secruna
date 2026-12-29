// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Main runs the Linux egress gate. Missing inputs or unavailable isolation
// return 2; a detected violation returns 1. It never substitutes a dry run.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("egress", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bin := f.String("binary", "", "built secruna executable")
	privacy := f.String("privacy", "PRIVACY.md", "command and destination table")
	log := f.String("verify-log", "", "verify a completed suite transcript")
	inside := f.Bool("inside", false, "internal namespace worker")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || (*bin == "") == (*log == "") || (*inside && *log != "") {
		_, _ = fmt.Fprintln(stderr, "egress: requires -binary FILE or -verify-log FILE and optional -privacy FILE")
		return 2
	}
	if *log != "" {
		if err := verifyLog(ctx, *privacy, *log); err != nil {
			_, _ = fmt.Fprintf(stderr, "egress: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "egress: every scripted command and recorded feed host verified")
		return 0
	}
	if runtime.GOOS != "linux" {
		_, _ = fmt.Fprintln(stderr, "egress: Linux network namespaces and strace required")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, suiteLimit(*inside))
	defer cancel()
	binPath, err := filepath.Abs(*bin)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "egress: binary path unavailable")
		return 2
	}
	if !*inside {
		self, err := os.Executable()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "egress: executable unavailable")
			return 2
		}
		argv := namespaceArgv(self, binPath, *privacy, os.Geteuid())
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == 1 {
				return 1
			}
			_, _ = fmt.Fprintln(stderr, "egress: namespace suite could not run")
			return 2
		}
		return 0
	}
	if err := isolated(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "egress: %v\n", err)
		return 2
	}
	if err := suite(ctx, binPath, *privacy, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "egress: %v\n", err)
		return 1
	}
	return 0
}

// suiteLimit bounds a worker. The hook corpus adds one traced process per
// payload and policy. The outer worker waits longer: killed first, it would
// leave the inner worker's traced command running.
func suiteLimit(inside bool) time.Duration {
	const inner = 10 * time.Minute
	if inside {
		return inner
	}
	return inner + time.Minute
}

func isolated(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("inspect namespace: %w", err)
	}
	return checkInterfaces(interfaces)
}

// namespaceArgv re-executes the driver as the inner worker in a new network
// namespace whose only interface, loopback, is brought up.
func namespaceArgv(self, binary, privacy string, euid int) []string {
	argv := []string{"unshare", "--net"}
	// CI invokes this driver with sudo. Mapping root into a new user namespace
	// loses the filesystem capabilities needed to traverse runner-owned 0750
	// ancestors of the checkout. Root can create the network namespace directly.
	if euid != 0 {
		argv = append(argv, "--map-root-user")
	}
	return append(argv, "sh", "-eu", "-c", `ip link set lo up; exec "$@"`, "egress", self, "egress", "-inside", "-binary", binary, "-privacy", privacy)
}

func checkInterfaces(interfaces []net.Interface) error {
	if len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagUp == 0 {
		return fmt.Errorf("namespace must contain only active loopback")
	}
	return nil
}

func readBounded(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open input: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, inputLimit+1))
	if err != nil {
		return "", fmt.Errorf("read input: %w", err)
	}
	if len(b) > inputLimit {
		return "", fmt.Errorf("input limit")
	}
	return string(b), nil
}

// cappedBuffer prevents an unexpectedly verbose command from exhausting the
// runner. Armed by expect, it closes seen once the output contains await, so a
// scripted client keeps its input open until the last response has arrived.
type cappedBuffer struct {
	mu    sync.Mutex
	b     strings.Builder
	await string
	seen  chan struct{}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.b.Len()+len(p) > inputLimit {
		return 0, fmt.Errorf("command output limit")
	}
	n, err := b.b.Write(p)
	if b.await != "" && strings.Contains(b.b.String(), b.await) {
		close(b.seen)
		b.await = ""
	}
	return n, err
}

// expect arms the buffer for the next awaited output and returns its signal.
func (b *cappedBuffer) expect(await string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.await, b.seen = await, make(chan struct{})
	if strings.Contains(b.b.String(), await) {
		close(b.seen)
		b.await = ""
	}
	return b.seen
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// feedStdin writes a scripted client and closes the input only after the
// awaited response or the deadline, because end of input stops a server.
func feedStdin(ctx context.Context, w io.WriteCloser, inv invocation, output *cappedBuffer) {
	// send waits for the response of the awaited id, a result or an error: a
	// refused request must end the script, not hold the input open.
	send := func(text, await string) {
		seen := output.expect(strings.TrimSuffix(await, `"result"`))
		_, _ = io.WriteString(w, text)
		select {
		case <-seen:
		case <-ctx.Done():
		}
	}
	send(inv.stdin, inv.await)
	for _, s := range inv.then {
		if ctx.Err() != nil {
			break
		}
		// The member scan_id with its unescaped quotes: a path or a message that
		// holds a text of the same form cannot match. Without it the id is empty
		// and list_findings is refused, which fails the case.
		id := ""
		if m := regexp.MustCompile(`"scan_id":"(s_[0-9a-f]{12})"`).FindStringSubmatch(output.String()); m != nil {
			id = m[1]
		}
		send(strings.ReplaceAll(s.send, "SCAN_ID", id), s.await)
	}
	_ = w.Close()
}

func runScripted(ctx context.Context, cmd *exec.Cmd, inv invocation, output *cappedBuffer) error {
	if inv.stdin == "" {
		return cmd.Run()
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go feedStdin(ctx, stdin, inv, output)
	return cmd.Wait()
}

// traceLimit bounds one traced command.
const traceLimit = 40 * time.Second

type driver struct {
	binary, dir  string
	tracer       string        // tracing program; empty means strace
	timeout      time.Duration // limit of one traced command; zero means traceLimit
	out          io.Writer
	scripted     bool
	traceCommand func(context.Context, invocation, string) (string, error)
	startProxy   func(context.Context) (recordingProxy, error)
}

func (d driver) trace(ctx context.Context, inv invocation, proxy string) (string, error) {
	args, expected := inv.args, inv.code
	if d.traceCommand != nil {
		return d.traceCommand(ctx, inv, proxy)
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(d.timeout, traceLimit))
	defer cancel()
	path := filepath.Join(d.dir, "trace")
	// Bind the trace to this invocation: a tracer that fails before writing
	// leaves no file, never the previous invocation's clean trace.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("trace reset: %w", err)
	}
	argv := straceArgv(d.binary, path, args)
	// Bound the trace file as well as captured output. The fixed shell program
	// passes all arguments separately; document and command text is never code.
	tracer := d.tracer
	if tracer == "" {
		tracer = "strace"
	}
	bounded := []string{"-eu", "-c", `ulimit -f 8192; exec "$@"`, "egress-trace", tracer}
	cmd := exec.CommandContext(ctx, "sh", append(bounded, argv...)...)
	cmd.WaitDelay = time.Second
	ownSession(cmd)
	cmd.Dir = d.dir
	cmd.Env = traceEnv(d.dir, inv, proxy)
	output := &cappedBuffer{}
	cmd.Stdout, cmd.Stderr = output, output
	err := runScripted(ctx, cmd, inv, output)
	if stop := ctx.Err(); stop != nil {
		return "", fmt.Errorf("secruna %s: stopped before it ended: %w", strings.Join(args, " "), stop)
	}
	text, readErr := readBounded(ctx, path)
	if readErr != nil {
		return "", fmt.Errorf("trace unavailable: %w", readErr)
	}
	network, execErr := checkExecutions(text, d.binary, inv.programs)
	if execErr != nil {
		return "", fmt.Errorf("secruna %s: %w", strings.Join(args, " "), execErr)
	}
	if err := checkTrace(network, proxy); err != nil {
		return "", fmt.Errorf("secruna %s: %w", strings.Join(args, " "), err)
	}
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return "", fmt.Errorf("trace execution: %w", err)
		}
		code = exit.ExitCode()
	}
	if code != expected && !slices.Contains(inv.codes, code) {
		return "", fmt.Errorf("secruna %s: exit %d, expected %d", strings.Join(args, " "), code, expected)
	}
	if !inv.complete(output.String()) {
		return "", fmt.Errorf("secruna %s: scripted client incomplete", strings.Join(args, " "))
	}
	prefix := ""
	if d.scripted {
		prefix = "case: "
	}
	if _, err := fmt.Fprintf(d.out, "%ssecruna %s: 0 connections%s\n", prefix, strings.Join(args, " "), proxyNote(proxy)); err != nil {
		return "", fmt.Errorf("write log: %w", err)
	}
	if _, err := fmt.Fprintf(d.out, "%ssecruna %s: %s\n", prefix, strings.Join(args, " "), executionNote(inv)); err != nil {
		return "", fmt.Errorf("write log: %w", err)
	}
	return output.String(), nil
}

// traceEnv is the whole environment of a traced command below dir: the
// fixture home with SECRUNA_HOME at its default $HOME/.secruna, or inv.home as
// SECRUNA_HOME, and the recording proxy if set.
func traceEnv(dir string, inv invocation, proxy string) []string {
	home := inv.home
	if home == "" {
		home = filepath.Join(dir, "home", ".secruna")
	}
	env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GODEBUG=netdns=go", "HOME=" + filepath.Join(dir, "home"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "SECRUNA_HOME=" + home, "TMPDIR=" + filepath.Join(dir, "tmp")}
	if proxy != "" {
		env = append(env, "HTTPS_PROXY=http://"+proxy)
	}
	return env
}

// straceArgv follows forks into one file. -q keeps attach messages off the
// stderr that the traced command shares, so they never enter help output.
// Every call that names a peer or sends a datagram is traced. io_uring_setup
// stands for all of io_uring, whose operations strace cannot show.
func straceArgv(binary, path string, args []string) []string {
	argv := []string{"-f", "-q", "-s", "256", "-o", path, "-e", "trace=connect,sendto,sendmsg,sendmmsg,io_uring_setup,execve,execveat", "--", binary}
	return append(argv, args...)
}

func proxyNote(proxy string) string {
	if proxy != "" {
		return " outside the recording proxy"
	}
	return ""
}

func suite(ctx context.Context, binary, privacy string, out io.Writer) error {
	text, err := readBounded(ctx, privacy)
	if err != nil {
		return err
	}
	rows, err := checkPrivacy(text)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "secruna-egress-")
	if err != nil {
		return fmt.Errorf("create fixture: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := fixture(ctx, dir); err != nil {
		return err
	}
	d := driver{binary: binary, dir: dir, out: out}
	if err := d.discover(ctx, rows, nil, 0); err != nil {
		return err
	}
	d.scripted = true
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if err := networkRow(key, rows[key]); err != nil {
			return err
		}
		if key == hookRow {
			continue // the corpus run below
		}
		commands, err := cases(key)
		if err != nil {
			return err
		}
		for _, command := range commands {
			switch {
			case key == "feed update":
				err = d.feed(ctx, command, rows[key])
			case proxied(key):
				err = d.proxied(ctx, command, rows[key])
			default:
				_, err = d.trace(ctx, command, "")
			}
			if err != nil {
				return err
			}
		}
	}
	if err := d.hookCorpus(ctx, hookCorpusDir, hookPolicyDir); err != nil {
		return err
	}
	return d.hookRouted(ctx)
}

// checkPrivacy reads the host table and the Control destinations of
// PRIVACY.md in the order the suite needs them, before anything is traced.
func checkPrivacy(text string) (map[string][]string, error) {
	rows, err := parsePrivacy(text)
	if err != nil {
		return nil, err
	}
	if err := documented(rows, otherInvocations); err != nil {
		return nil, err
	}
	if err := documented(rows, hookRow); err != nil {
		return nil, err
	}
	dests, err := parseControlDestinations(text)
	if err != nil {
		return nil, err
	}
	if err := coverControl(rows, dests); err != nil {
		return nil, err
	}
	return rows, nil
}

// networkRow refuses a destination on any host-table row except feed update
// and the three commands that parsePrivacy admits for the configured Control
// origin (login, logout, sync).
func networkRow(key string, hosts []string) error {
	if len(hosts) != 0 && !slices.Contains([]string{"feed update", "login", "logout", "sync"}, key) {
		return fmt.Errorf("unexpected network command: %s", key)
	}
	return nil
}

func (d driver) discover(ctx context.Context, rows map[string][]string, path []string, depth int) error {
	if depth > 4 {
		return fmt.Errorf("help depth limit")
	}
	name, code := strings.Join(path, " "), 0
	if name == "" {
		name, code = "--help", 2
	}
	if err := documented(rows, name); err != nil {
		return err
	}
	args := append(slices.Clone(path), "--help")
	help, err := d.trace(ctx, invocation{args: args, code: code}, "")
	if err != nil {
		return err
	}
	children, flags, err := parseHelp(help)
	if err != nil {
		return err
	}
	if len(children) > 32 {
		return fmt.Errorf("help command limit")
	}
	if name == "scan" {
		commands, err := cases(name)
		if err != nil {
			return err
		}
		var runs [][]string
		for _, c := range commands {
			runs = append(runs, c.args)
		}
		if err := coveredFlags(flags, runs); err != nil {
			return err
		}
	}
	for _, child := range children {
		if err := d.discover(ctx, rows, append(slices.Clone(path), child), depth+1); err != nil {
			return err
		}
	}
	return nil
}
