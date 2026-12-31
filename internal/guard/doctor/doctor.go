// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
)

// The statuses of a doctor line (guard-runtime §13.2).
const (
	StatusOK   = "ok"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// The checks of guard-runtime §13.2 that doctor runs (1 to 9 and registration home). A failing check is logged
// as guard.error with code "doctor.<check>".
const (
	CheckControl       = "control"           // 9 (enrolled only)
	CheckBinary        = "binary"            // 1
	CheckRegistration  = "registration"      // 2
	CheckClientVersion = "client_version"    // 3
	CheckManaged       = "managed"           // 4
	CheckPolicy        = "policy"            // 5
	CheckRoundTrip     = "round_trip"        // 6
	CheckFailurePath   = "failure_path"      // 7
	CheckLog           = "log"               // 8
	CheckHome          = "registration_home" // 10 (registration path, settings env)
	CheckManagedConfig = "managed_config"    // managed configuration, when one exists
	CheckMaintenance   = "maintenance"       // tamper check and retention of the hook; warns only
)

const (
	roundTripBudget = 150 * time.Millisecond // check 6
	versionBudget   = time.Second            // check 1
	lockBudget      = 50 * time.Millisecond  // check 8
	nonceTTL        = 30 * time.Second       // check 6
	hookLimit       = 10 * time.Second       // the longest doctor waits for one hook process
	pipeLimit       = time.Second            // the longest its output may stay open after it ended
	maxAnswer       = 64 << 10               // bytes of one hook answer doctor keeps
	maxManifest     = 1 << 20

	// failClosedText is guard-runtime §3.2 row fail_closed, as the hook writes it.
	failClosedText = `Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".` + "\n"
)

// Result is the outcome of one check: a status, a short detail and, unless ok, the remedy.
// Detail never repeats content of a client file other than event names.
type Result struct {
	Status, Detail, Remedy string
	// Block is printed indented under the line: the device status of the Control check (FR-4.20).
	Block []string
}

// Line is one line of the doctor output: one check of one client ("all" for checks 5 and 8).
type Line struct {
	Client, Check string
	Result
}

// Install is one install of state/applied.json that doctor checks.
type Install struct {
	Client, Mode, Scope, ClientVersion string
	Surface                            string   // the Cursor surface: ide, cli or any; empty counts as any
	StateHome                          string   // state_home recorded by apply
	ProjectRoot                        string   // project_root of a project-scope install
	Files                              []string // the files apply wrote; the JSON ones hold the registrations
}

// Options configures Run. Version, Managed and Policy are checks 3, 4 and 5, supplied by the
// caller, which may import the compiler and apply; a nil one fails as not assessed. Emit
// appends one guard.error record; nil logs nothing.
type Options struct {
	Home             string
	Clients          []string // --client; empty: every install
	Now              func() time.Time
	NewNonce         func() string
	Version, Managed func(context.Context, Install) Result
	Policy           func(context.Context) Result
	// Control is check 9 on an enrolled device (GET /healthz, a signed membership request, the clock offset),
	// supplied by the caller, which may import the device client; nil fails as not assessed.
	Control func(context.Context) Result
	// ManagedConfig checks the managed configuration IT deployed; false when there is none (no line). Supplied by
	// the caller, which may import the managed reader; nil adds no line.
	ManagedConfig func(context.Context) (Result, bool)
	Emit          func(ctx context.Context, code string) error
	// RoundTripBudget is the longest wall time of one round trip; zero is the design's 150 ms.
	RoundTripBudget time.Duration
}

// Run runs checks 1 to 8 and the registration home check of guard-runtime §13.2 for each install and returns one line per
// check, then emits one guard.error per failing check. A missing or unreadable manifest and
// every check that cannot be assessed fail (fail closed).
func Run(ctx context.Context, o Options) []Line {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewNonce == nil {
		o.NewNonce = newNonce
	}
	if o.RoundTripBudget <= 0 {
		o.RoundTripBudget = roundTripBudget
	}
	lines := []Line{{Client: "all", Check: CheckPolicy, Result: call(o.Policy == nil, func() Result { return o.Policy(ctx) })}}
	installs, err := readInstalls(o.Home)
	if err != nil || len(installs) == 0 {
		lines = append(lines, Line{"all", CheckRegistration, fail("no readable install in state/applied.json", "run secruna guard apply")})
	}
	requested := slices.Compact(slices.Sorted(slices.Values(o.Clients)))
	for _, client := range requested {
		switch {
		case expectedEvents(client) == nil:
			lines = append(lines, Line{"all", CheckRegistration, fail("unknown requested client; not assessed", "use --client claude-code, cursor or codex")})
		case !slices.ContainsFunc(installs, func(in Install) bool { return in.Client == client }):
			lines = append(lines, Line{client, CheckRegistration, fail("no install for the requested client; not assessed", "run secruna guard apply --client "+client)})
		}
	}
	for _, in := range installs {
		if len(o.Clients) != 0 && !slices.Contains(o.Clients, in.Client) {
			continue
		}
		home := checkInstallHome(ctx, in)
		var regs map[string][]registration
		reg := fail("registration not assessed", "re-run secruna guard apply")
		if home.Status == StatusOK {
			regs, reg = readRegistrations(in)
			// The registrations carry --home, so a redirect in the settings does not keep them from running below.
			if env := checkSettingsEnv(ctx, in); env.Status != StatusOK {
				home = env
			}
		}
		lines = append(lines,
			Line{in.Client, CheckHome, home},
			Line{in.Client, CheckBinary, checkBinary(ctx, regs)},
			Line{in.Client, CheckRegistration, reg},
			Line{in.Client, CheckClientVersion, call(o.Version == nil, func() Result { return o.Version(ctx, in) })},
			Line{in.Client, CheckManaged, call(o.Managed == nil, func() Result { return o.Managed(ctx, in) })})
		trip, path := roundTrips(ctx, o, in, regs)
		lines = append(lines, Line{in.Client, CheckRoundTrip, trip}, Line{in.Client, CheckFailurePath, path})
	}
	lines = append(lines, Line{"all", CheckLog, checkLog(ctx, o.Home)}, Line{"all", CheckMaintenance, checkMaintenance(ctx, o.Home, o.Now())})
	// Check 9 runs on an enrolled device; an enrolment that cannot be examined counts as enrolled.
	if _, err := os.Lstat(filepath.Join(o.Home, "control", "device.json")); !errors.Is(err, os.ErrNotExist) {
		lines = append(lines, Line{"all", CheckControl, call(o.Control == nil, func() Result { return o.Control(ctx) })})
	}
	if o.ManagedConfig != nil {
		if r, present := o.ManagedConfig(ctx); present {
			lines = append(lines, Line{"all", CheckManagedConfig, call(false, func() Result { return r })})
		}
	}
	var failed []string
	for _, l := range lines {
		if l.Status == StatusFail && !slices.Contains(failed, l.Check) {
			failed = append(failed, l.Check)
		}
	}
	slices.Sort(failed)
	for _, c := range failed {
		if o.Emit != nil {
			_ = o.Emit(ctx, "doctor."+c) // best effort: the output already reports the failure
		}
	}
	return lines
}

// Failed reports whether any line fails (exit 1).
func Failed(lines []Line) bool {
	return slices.ContainsFunc(lines, func(l Line) bool { return l.Status != StatusOK && l.Status != StatusWarn })
}

// Render prints one line per check and, for every line that is not ok, its remedy.
func Render(lines []Line) string {
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "%-4s  %-11s  %-14s  %s\n", l.Status, l.Client, l.Check, l.Detail)
		if l.Status != StatusOK && l.Remedy != "" {
			fmt.Fprintf(&b, "      remedy: %s\n", l.Remedy)
		}
		for _, text := range l.Block {
			fmt.Fprintf(&b, "      %s\n", clean(text))
		}
	}
	return b.String()
}

func fail(detail, remedy string) Result {
	return Result{Status: StatusFail, Detail: detail, Remedy: remedy}
}

func call(missing bool, f func() Result) Result {
	if missing {
		return fail("not assessed", "report this as a bug")
	}
	r := f()
	if r.Status != StatusOK && r.Status != StatusWarn {
		r.Status = StatusFail // an unknown status is not a pass
	}
	return r
}

func readInstalls(home string) ([]Install, error) {
	raw, err := readBounded(filepath.Join(home, "state", "applied.json"))
	if err != nil {
		return nil, err
	}
	var m struct {
		StateHome string `json:"state_home"`
		Installs  []struct {
			Client, Surface, Mode, Scope string
			ClientVersion                string `json:"client_version"`
			ProjectRoot                  string `json:"project_root"`
			Files                        []struct{ Path, Format string }
		}
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("doctor: manifest: %w", err)
	}
	out := make([]Install, 0, len(m.Installs))
	for _, in := range m.Installs {
		i := Install{Client: in.Client, Surface: in.Surface, Mode: in.Mode, Scope: in.Scope, ClientVersion: in.ClientVersion, StateHome: m.StateHome, ProjectRoot: in.ProjectRoot}
		for _, f := range in.Files {
			if f.Format == "json" {
				i.Files = append(i.Files, f.Path)
			}
		}
		out = append(out, i)
	}
	return out, nil
}

// readBounded reads a regular file of at most maxManifest bytes; anything else is an error.
func readBounded(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("doctor: not a regular file")
	}
	f, err := os.Open(name) //nolint:gosec // G304: the designed manifest path or a client file the manifest names.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil || len(raw) > maxManifest {
		return nil, errors.New("doctor: unreadable or oversized file")
	}
	return raw, nil
}

// expected is one registration Part B prescribes: event, timeout and whether enforce needs the
// client's fail-closed key on it (policy-language B.3; Codex has no such key).
type expected struct {
	event      string
	timeout    int
	failClosed bool
}

func expectedEvents(client string) []expected {
	switch client {
	case "claude-code":
		return []expected{{"PreToolUse", 120, true}, {"PostToolUse", 10, false}, {"PostToolUseFailure", 10, false}, {"SessionStart", 10, false}, {"ConfigChange", 10, false}}
	case "cursor":
		return []expected{{"preToolUse", 120, true}, {"beforeShellExecution", 120, true}, {"beforeMCPExecution", 120, true}, {"beforeReadFile", 120, true}, {"postToolUse", 10, false}, {"postToolUseFailure", 10, false}, {"sessionStart", 10, false}}
	case "codex":
		return []expected{{"PreToolUse", 120, false}, {"PostToolUse", 10, false}, {"SessionStart", 10, false}}
	}
	return nil
}

// registration is one Guard registration read from a client file.
type registration struct {
	argv       []string
	line       string // the command line the client gives to a shell; empty for exec form
	timeout    int
	failClosed bool
}

// registrations reads the Guard registrations of the install from its client files (not the
// manifest) and checks them against Part B: check 2. It returns one registration per event
// for callers that only inspect event presence and binary paths (guard status).
func registrations(in Install) (map[string]registration, Result) {
	all, res := readRegistrations(in)
	if len(all) == 0 {
		return nil, res
	}
	first := make(map[string]registration, len(all))
	for event, list := range all {
		if len(list) > 0 {
			first[event] = list[0]
		}
	}
	return first, res
}

// hasFailClosed reports whether a handler carries the client's own fail-closed key (Part B.3).
func hasFailClosed(client, onFailure string, failClosed bool) bool {
	switch client {
	case "claude-code":
		return onFailure == "block"
	case "cursor":
		return failClosed
	default:
		return false
	}
}

// readRegistrations reads every Guard registration of the install from its client files (not
// the manifest) and checks every registration against Part B: check 2.
func readRegistrations(in Install) (map[string][]registration, Result) {
	want := expectedEvents(in.Client)
	if want == nil || (in.Mode != "enforce" && in.Mode != "observe") {
		return nil, fail("unknown client or mode in the manifest; not assessed", "re-run secruna guard apply")
	}
	regs := map[string][]registration{}
	for _, path := range in.Files {
		raw, err := readBounded(path)
		if err != nil {
			return nil, fail("a client file is unreadable; not assessed", "re-run secruna guard apply")
		}
		doc, err := pluginObject(raw)
		var events map[string][]map[string]json.RawMessage
		if err != nil || doc["hooks"] == nil || json.Unmarshal(doc["hooks"], &events) != nil {
			continue // a JSON file without hooks (native settings)
		}
		// Check the same bytes from which commands are selected: the file may
		// have changed since Run's home check. Status has no manifest home here.
		if in.StateHome != "" {
			findings, err := CheckRegistrationHome(in.Client, raw, in.StateHome)
			if err != nil || len(findings) != 0 {
				return nil, fail("registration home changed or not assessed", "re-run secruna guard apply")
			}
		}
		names := make([]string, 0, len(events))
		for event := range events {
			names = append(names, event)
		}
		slices.Sort(names)
		for _, event := range names {
			for _, entry := range events[event] {
				handlers := []map[string]json.RawMessage{entry}
				if inner, nested := entry["hooks"]; nested && json.Unmarshal(inner, &handlers) != nil {
					continue
				}
				for _, h := range handlers {
					argv, line, ok := clientCommand(h, runtime.GOOS, in.Client)
					if !ok {
						continue
					}
					if guardRegistration(argv) && slices.Contains(argv, in.Client) {
						var r struct {
							Timeout    int    `json:"timeout"`
							OnFailure  string `json:"onFailure"`
							FailClosed bool   `json:"failClosed"`
						}
						_ = json.Unmarshal(mustJSON(h), &r)
						regs[event] = append(regs[event], registration{
							argv:       argv,
							line:       line,
							timeout:    r.Timeout,
							failClosed: hasFailClosed(in.Client, r.OnFailure, r.FailClosed),
						})
					}
				}
			}
		}
	}
	for _, w := range want {
		list := regs[w.event]
		if len(list) == 0 {
			return regs, fail("no Guard registration for "+w.event, "re-run secruna guard apply")
		}
		for _, r := range list {
			switch {
			case !filepath.IsAbs(r.argv[0]):
				return regs, fail(w.event+": the binary path is not absolute", "re-run secruna guard apply")
			case !shellPlainFor(r.line, runtime.GOOS):
				return regs, fail(w.event+": a shell would change the command line", "re-run secruna guard apply")
			case r.timeout != w.timeout:
				return regs, fail(fmt.Sprintf("%s: timeout %d s, expected %d s", w.event, r.timeout, w.timeout), "re-run secruna guard apply")
			case in.Mode == "enforce" && w.failClosed && !r.failClosed:
				return regs, fail(w.event+": the fail-closed key is missing in enforce", "re-run secruna guard apply")
			}
		}
		if len(list) > 1 {
			return regs, fail(w.event+": duplicate Guard registrations", "re-run secruna guard apply")
		}
	}
	if len(regs) > len(want) { // every expected event has one, so the rest are not the compiler's
		return regs, fail("unexpected Guard registration for another event", "re-run secruna guard apply; if it persists, remove the extra Guard hook from the client file")
	}
	return regs, Result{Status: StatusOK, Detail: fmt.Sprintf("%d registrations", len(want))}
}

// clientCommand is the command of a handler as the client runs it on goos: its argument vector and,
// for the shell form (no args) outside Windows, the command line the client gives to a shell. On
// Windows Codex runs commandWindows directly, while Cursor runs command through PowerShell.
func clientCommand(h map[string]json.RawMessage, goos, client string) (argv []string, line string, ok bool) {
	lines, ok := commandLines(h)
	if !ok {
		return nil, "", false
	}
	if goos == "windows" {
		if client == "cursor" {
			if raw := h["args"]; raw != nil && string(raw) != "null" {
				return nil, "", false
			}
			line, _ = jsonString(h["command"])
			return lines[0], line, true
		}
		return lines[len(lines)-1], line, true
	}
	if raw := h["args"]; raw == nil || string(raw) == "null" {
		line, _ = jsonString(h["command"])
	}
	return lines[0], line, true
}

// shellPlain reports whether a POSIX shell reads line as splitCommand does: no expansion, operator,
// comment or escape. doctor runs no other line.
func shellPlain(line string) bool {
	var quote rune
	for _, r := range line {
		switch {
		case r == quote:
			quote = 0
		case quote == '\'':
		case quote == '"':
			if strings.ContainsRune("$`\\!", r) {
				return false
			}
		case r == '\'' || r == '"':
			quote = r
		case strings.ContainsRune("$`\\!;&|<>(){}[]*?~#\n\r", r):
			return false
		}
	}
	return quote == 0
}

// shellPlainFor accepts only the compiler's literal command form. PowerShell's call operator
// is required on Windows; doubled single quotes have different meanings to splitCommand.
func shellPlainFor(line, goos string) bool {
	if goos == "windows" && line != "" {
		var call bool
		line, call = strings.CutPrefix(strings.TrimSpace(line), "& ")
		if !call || !strings.HasPrefix(strings.TrimSpace(line), "'") || strings.Contains(line, "''") {
			return false
		}
	}
	return shellPlain(line)
}

func mustJSON(h map[string]json.RawMessage) []byte {
	raw, _ := json.Marshal(h)
	return raw
}

// checkBinary is check 1: every registered binary exists, is executable and answers --version
// within 1 s; a script or an npm shim instead of the native binary is a warning (SEC-130).
func checkBinary(ctx context.Context, regs map[string][]registration) Result {
	var bins []string
	for _, list := range regs {
		for _, r := range list {
			if !slices.Contains(bins, r.argv[0]) {
				bins = append(bins, r.argv[0])
			}
		}
	}
	slices.Sort(bins)
	if len(bins) == 0 {
		return fail("no registered binary; not assessed", "re-run secruna guard apply")
	}
	res := Result{Status: StatusOK, Detail: "answers --version"}
	for _, bin := range bins {
		info, err := os.Stat(bin)
		if err != nil || !runnable(info, runtime.GOOS) {
			return fail("the registered binary is missing or not executable", "reinstall secruna, then re-run secruna guard apply")
		}
		vctx, cancel := context.WithTimeout(ctx, versionBudget)
		err = exec.CommandContext(vctx, bin, "--version").Run() //nolint:gosec // G204: the binary of a Guard registration.
		cancel()
		if err != nil {
			return fail("the registered binary does not answer --version within 1 s", "reinstall secruna, then re-run secruna guard apply")
		}
		if shim(bin) {
			res = Result{Status: StatusWarn, Detail: "the registration points at a script or npm shim, not the native binary", Remedy: "re-run secruna guard apply from the native binary"}
		}
	}
	return res
}

// runnable reports whether info is a regular file that goos lets run. Windows has no execute
// permission; there the start for --version decides.
func runnable(info os.FileInfo, goos string) bool {
	return info.Mode().IsRegular() && (goos == "windows" || info.Mode().Perm()&0o111 != 0)
}

// shim reports whether bin is not the native binary: it does not start like an executable of a
// release platform (ELF, Mach-O or PE), or it is a file of an npm package. Unreadable counts as a shim.
func shim(bin string) bool {
	resolved, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return true
	}
	if strings.Contains(filepath.ToSlash(resolved), "/node_modules/") || strings.HasSuffix(resolved, ".js") {
		return true
	}
	f, err := os.Open(resolved)
	if err != nil {
		return true
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 4)
	n, _ := io.ReadFull(f, head)
	return !slices.ContainsFunc([]string{"\x7fELF", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "MZ"}, func(magic string) bool {
		return strings.HasPrefix(string(head[:n]), magic)
	})
}

// preExecution are the events the round trip and the failure path run (§13.2 check 6).
func preExecution(client string) []string {
	if client == "cursor" {
		return []string{"preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile"}
	}
	return []string{"PreToolUse"}
}

// roundTrips are checks 6 and 7: with a nonce file valid for 30 s, the exact command line of
// every registered pre-execution event runs once with a synthetic payload and once with the
// panic fault, and the answers must have the shape of §4.5.
func roundTrips(ctx context.Context, o Options, in Install, regs map[string][]registration) (Result, Result) {
	notAssessed := fail("not assessed", "fix the failing checks above, then run secruna guard doctor again")
	var events []string
	for _, e := range preExecution(in.Client) {
		if len(regs[e]) > 0 {
			events = append(events, e)
		}
	}
	if len(events) == 0 || (in.Mode != "enforce" && in.Mode != "observe") {
		return notAssessed, notAssessed
	}
	for _, e := range events {
		if slices.ContainsFunc(regs[e], func(r registration) bool { return !shellPlainFor(r.line, runtime.GOOS) }) {
			return notAssessed, notAssessed // never run what the shell would expand
		}
	}
	nonce := o.NewNonce()
	dir := filepath.Join(o.Home, "state", "selftest")
	file := filepath.Join(dir, nonce)
	stamp, err := json.Marshal(map[string]time.Time{"expires_at": o.Now().Add(nonceTTL).UTC()})
	if err != nil || os.MkdirAll(dir, 0o700) != nil || os.WriteFile(file, stamp, 0o600) != nil {
		return notAssessed, notAssessed
	}
	defer func() { _ = os.Remove(file) }()
	cwd, err := os.MkdirTemp("", "secruna-selftest-")
	if err != nil {
		return notAssessed, notAssessed
	}
	defer func() { _ = os.RemoveAll(cwd) }()
	enforce := in.Mode == "enforce"
	trip, path := Result{Status: StatusOK, Detail: fmt.Sprintf("%d events", len(events))}, Result{Status: StatusOK, Detail: fmt.Sprintf("%d events", len(events))}
	remedy := "re-run secruna guard apply; if it persists, report it with the output of secruna guard doctor"
	var slowest time.Duration
	for _, e := range events {
		for _, reg := range regs[e] {
			out, errOut, code, took, err := runHook(ctx, o.Now, reg, payload(in.Client, e, nonce, cwd, false))
			slowest = max(slowest, took)
			switch {
			case trip.Status != StatusOK:
			case err != nil:
				trip = fail(e+": the hook did not run", remedy)
			case errOut != "" || code != 0 || (enforce && !denied(in.Client, e, out)) || (!enforce && !allowed(in.Client, out)):
				trip = fail(e+": wrong answer to the self-test", remedy)
			case took > o.RoundTripBudget:
				trip = fail(fmt.Sprintf("%s: %d ms, more than %d ms", e, took.Milliseconds(), o.RoundTripBudget.Milliseconds()), remedy)
			}
			out, errOut, code, _, err = runHook(ctx, o.Now, reg, payload(in.Client, e, nonce, cwd, true))
			switch {
			case path.Status != StatusOK:
			case err != nil:
				path = fail(e+": the hook did not run", remedy)
			case enforce && (code != 2 || errOut != failClosedText || out != ""):
				path = fail(e+": an internal error does not fail closed", remedy)
			case !enforce && (code != 0 || !allowed(in.Client, out)):
				path = fail(e+": an internal error in observe does not allow", remedy)
			}
		}
	}
	if trip.Status == StatusOK {
		trip.Detail = fmt.Sprintf("%d events, slowest %d ms", len(events), slowest.Milliseconds())
	}
	return trip, path
}

// hookArgv preserves the shell command and, for PowerShell, the native program's exit code.
func hookArgv(reg registration, goos string) []string {
	if reg.line == "" {
		return reg.argv
	}
	if goos == "windows" {
		return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", reg.line + "; exit $LASTEXITCODE"}
	}
	return []string{"/bin/sh", "-c", reg.line}
}

// runHook runs reg with payload on standard input and returns what the client would see. Shell forms
// run through /bin/sh on POSIX and PowerShell for Cursor on Windows (guard-runtime §16).
func runHook(ctx context.Context, now func() time.Time, reg registration, payload []byte) (stdout, stderr string, code int, took time.Duration, err error) {
	ctx, cancel := context.WithTimeout(ctx, hookLimit)
	defer cancel()
	argv := hookArgv(reg, runtime.GOOS)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: the exact command line of a Guard registration (§13.2).
	cmd.Stdin = bytes.NewReader(payload)
	cmd.WaitDelay = pipeLimit // a child of a killed shell may still hold the output
	var out, errOut limited
	cmd.Stdout, cmd.Stderr = &out, &errOut
	start := now()
	err = cmd.Run()
	took = now().Sub(start)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code, err = exit.ExitCode(), nil
	}
	return out.String(), errOut.String(), code, took, err
}

// limited keeps the first maxAnswer bytes written to it.
type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxAnswer - l.Len(); room > 0 {
		l.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// payload is a minimal pre-execution payload of client and event that carries the self-test
// members; its own action (git status) is replaced by the hook's synthetic actions.
func payload(client, event, nonce, cwd string, fault bool) []byte {
	p := map[string]any{"cwd": cwd, "hook_event_name": event, "secruna_selftest": nonce, "tool_use_id": "secruna-selftest"}
	if fault {
		p["secruna_selftest_fault"] = "panic"
	}
	if client != "cursor" {
		p["session_id"], p["tool_name"], p["tool_input"] = "secruna-selftest", "Bash", map[string]string{"command": "git status"}
		if client == "codex" {
			p["permission_mode"], p["turn_id"] = "default", "secruna-selftest"
		}
	} else {
		p["conversation_id"], p["generation_id"], p["workspace_roots"] = "secruna-selftest", "secruna-selftest", []string{cwd}
		switch event {
		case "preToolUse":
			p["tool_name"], p["tool_input"] = "Shell", map[string]string{"command": "git status", "working_directory": cwd}
		case "beforeShellExecution":
			p["command"], p["sandbox"] = "git status", false
		case "beforeMCPExecution":
			p["tool_name"], p["tool_input"], p["mcp_server_name"] = "selftest", "{}", "secruna-selftest"
		case "beforeReadFile":
			p["file_path"], p["content"], p["attachments"] = filepath.Join(cwd, "selftest"), "", []string{}
		}
	}
	raw, _ := json.Marshal(p) // only strings, booleans and string slices
	return raw
}

// denied is the blocked answer of §4.1-§4.3 and §4.5: a single JSON object with no trailing
// output and the exact fields of the client and event, with exit 0.
func denied(client, event, stdout string) bool {
	top, ok := singleJSONObject(stdout)
	if !ok {
		return false
	}
	if client == "cursor" {
		wantKeys := 3
		if event == "beforeReadFile" {
			wantKeys = 2
		}
		if len(top) != wantKeys || !jsonStringEqual(top["permission"], "deny") || !blockedMessage(top["user_message"]) {
			return false
		}
		if event == "beforeReadFile" {
			_, hasAgent := top["agent_message"]
			return !hasAgent
		}
		return blockedMessage(top["agent_message"])
	}
	if len(top) != 1 {
		return false
	}
	rawInner, ok := top["hookSpecificOutput"]
	if !ok {
		return false
	}
	inner, ok := singleJSONObject(string(rawInner))
	if !ok || len(inner) != 3 {
		return false
	}
	return jsonStringEqual(inner["hookEventName"], event) &&
		jsonStringEqual(inner["permissionDecision"], "deny") &&
		blockedMessage(inner["permissionDecisionReason"])
}

func singleJSONObject(s string) (map[string]json.RawMessage, bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "{") {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return obj, true
}

func jsonString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func jsonStringEqual(raw json.RawMessage, want string) bool {
	s, ok := jsonString(raw)
	return ok && s == want
}

func blockedMessage(raw json.RawMessage) bool {
	s, ok := jsonString(raw)
	return ok && strings.HasPrefix(s, "Secruna Guard: BLOCKED — ")
}

// allowed is the no_objection and fail_open answer of §4.5: no output, or on Cursor allow.
func allowed(client, stdout string) bool {
	if client == "cursor" {
		return strings.TrimSpace(stdout) == `{"permission":"allow"}`
	}
	return stdout == ""
}

// checkLog is check 8: guard log --verify passes and the lock is taken within 50 ms.
// An empty log fails closed (guard log --verify exits 1 on no_records) with a remedy suited
// to a fresh install rather than suspected tampering.
func checkLog(ctx context.Context, home string) Result {
	rep, err := eventlog.Verify(ctx, home)
	if err == nil && rep.Failure != nil && rep.Failure.Reason == eventlog.ReasonNoRecords {
		return fail("the event log has no records yet; not assessed", "run secruna guard apply or trigger a client hook call, then run secruna guard doctor again")
	}
	if err != nil || !rep.Intact() {
		return fail("the event log does not verify ("+rep.String()+")", "run secruna guard log --verify and keep the log for analysis")
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "events", ".lock"), fslock.Options{Budget: lockBudget})
	if err != nil {
		return fail("the log lock was not taken within 50 ms", "end any stuck secruna process, then run secruna guard doctor again")
	}
	_ = lock.Release()
	return Result{Status: StatusOK, Detail: rep.String()}
}

func newNonce() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw) // crypto/rand.Read does not fail (Go 1.24)
	return base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding).EncodeToString(raw)
}
