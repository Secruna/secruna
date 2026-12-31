// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/report"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// followInterval is the poll interval of guard log --follow (guard-runtime §8.8).
const followInterval = 250 * time.Millisecond

// errWhen is the refusal of a --since or --until value; it never echoes the value.
var errWhen = errors.New("--since and --until take a duration (90m, 2h, 7d), a date (2026-11-22) or an RFC 3339 time")

// logDevice is what guard log reads from the machine.
type logDevice struct {
	Home  string
	Now   func() time.Time
	Sleep func(context.Context, time.Duration) error // the wait between two polls of --follow
}

// guardLogOptions are the flags of guard log (ux §2.6).
type guardLogOptions struct {
	Since, Until, Rule, Client, Enforced string
	Decision                             []string
	JSON, Verify, Follow                 bool
}

// newGuardLog returns the log subcommand of the guard command (guard-runtime §8.8).
func newGuardLog(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	return guardLogCommand(ctx, stdout, stderr, code, func() (logDevice, error) {
		home, err := guardHome(tty.System(nil, nil).Getenv)
		return logDevice{Home: home, Now: time.Now, Sleep: sleepCtx}, err
	})
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// guardLogCommand builds the command with the device that device returns.
func guardLogCommand(ctx context.Context, stdout, stderr io.Writer, code *int, device func() (logDevice, error)) *cobra.Command {
	var o guardLogOptions
	c := &cobra.Command{
		Use:   "log [--since 2h] [--until …] [--decision auto,ask,blocked] [--rule ID] [--client NAME] [--enforced true|false] [--json] [--verify] [--follow]",
		Short: "Show the decisions of the local event log, or verify its hash chain",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			dev, err := device()
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "secruna guard log: no home directory")
				*code = ExitInternal
				return nil
			}
			*code = guardLog(ctx, o, dev, stdout, stderr)
			return nil
		},
	}
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	f := c.Flags()
	f.StringVar(&o.Since, "since", "", "Earliest time: a duration back from now (90m, 2h, 7d), a date or an RFC 3339 time")
	f.StringVar(&o.Until, "until", "", "End of the period, not included, in the forms of --since (default: no end)")
	f.StringSliceVar(&o.Decision, "decision", nil, "Decisions to show: auto, ask, blocked (comma-separated)")
	f.StringVar(&o.Rule, "rule", "", "Show only decisions of this rule id")
	f.StringVar(&o.Client, "client", "", "Show only decisions of this client")
	f.StringVar(&o.Enforced, "enforced", "", "true: enforced decisions only; false: observe-mode decisions only")
	f.BoolVar(&o.JSON, "json", false, "Print one JSON record per line")
	f.BoolVar(&o.Verify, "verify", false, "Verify the hash chain of the log; exit 1 at the first break")
	f.BoolVar(&o.Follow, "follow", false, "Keep printing new decisions, polling every 250 ms")
	return c
}

// parseWhen reads a --since or --until value relative to now; "" is the zero time.
func parseWhen(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d >= 0 && d <= 3650 {
			return now.UTC().AddDate(0, 0, -d), nil // UTC days of 24 hours, as the log and the report count them
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errWhen
}

// logFilter is the selection of guard log.
type logFilter struct {
	since, until  time.Time
	decisions     []string
	rule, client  string
	enforced, any bool
}

func newLogFilter(o guardLogOptions, now time.Time) (logFilter, error) {
	since, serr := parseWhen(o.Since, now)
	until, uerr := parseWhen(o.Until, now)
	if serr != nil || uerr != nil {
		return logFilter{}, errWhen
	}
	f := logFilter{since: since, until: until, decisions: o.Decision, rule: o.Rule, client: o.Client, any: o.Enforced == ""}
	for _, d := range o.Decision {
		if d != "auto" && d != "ask" && d != "blocked" {
			return logFilter{}, errors.New("--decision takes auto, ask or blocked")
		}
	}
	switch o.Enforced {
	case "", "false":
	case "true":
		f.enforced = true
	default:
		return logFilter{}, errors.New("--enforced takes true or false")
	}
	return f, nil
}

// match reports whether e is a decision record that the filter selects.
func (f logFilter) match(e schema.Event) bool {
	ts, err := time.Parse(time.RFC3339Nano, e.TS)
	return err == nil && e.Type == "guard.decision" &&
		(f.since.IsZero() || !ts.Before(f.since)) && (f.until.IsZero() || ts.Before(f.until)) &&
		(len(f.decisions) == 0 || slices.Contains(f.decisions, e.Decision)) &&
		(f.rule == "" || e.RuleID == f.rule) && (f.client == "" || e.Client == f.client) &&
		(f.any || (e.Enforced != nil && *e.Enforced) == f.enforced)
}

// guardLog is secruna guard log (ux §2.6, guard-runtime §8.8); it returns the exit code.
func guardLog(ctx context.Context, o guardLogOptions, dev logDevice, stdout, stderr io.Writer) int {
	if o.Verify {
		rep, err := eventlog.Verify(ctx, dev.Home)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "secruna guard log: the event log cannot be read; it is not verified")
			return ExitInternal
		}
		_, _ = fmt.Fprintln(stdout, rep.String())
		return rep.ExitCode()
	}
	f, err := newLogFilter(o, dev.Now())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna guard log: %v\n", err)
		return ExitUsage
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	if !o.JSON {
		_, _ = fmt.Fprintln(w, "TIME\tCLIENT\tDECISION\tRULE\tACTION\tREASON")
	}
	emit := func(e schema.Event) {
		if f.match(e) {
			printEvent(w, e, o.JSON)
		}
	}
	read, err := report.Walk(ctx, dev.Home, f.since, emit)
	if err != nil {
		return logUnreadable(stderr)
	}
	_ = w.Flush()
	code := reportUnreadable(stderr, read.Unreadable)
	if o.Follow {
		code = max(code, followLog(ctx, dev, read.File, read.Offset, stderr, func(e schema.Event) { emit(e); _ = w.Flush() }))
	}
	return code
}

// logUnreadable reports that the log itself cannot be read.
func logUnreadable(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "secruna guard log: the event log cannot be read")
	return ExitInternal
}

// reportUnreadable reports n unreadable lines on stderr; it returns ExitFindings when n > 0.
func reportUnreadable(stderr io.Writer, n int) int {
	if n == 0 {
		return ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "secruna guard log: %d lines of the event log could not be read\n", n)
	return ExitFindings
}

// displayStrings replaces every string of v with its display form (redaction point R7).
func displayStrings(v reflect.Value) {
	switch k := v.Kind(); {
	case k == reflect.String:
		v.SetString(report.Display(v.String()))
	case k == reflect.Pointer && !v.IsNil():
		displayStrings(v.Elem())
	case k == reflect.Struct:
		for i := range v.NumField() {
			displayStrings(v.Field(i))
		}
	case k == reflect.Slice:
		for i := range v.Len() {
			displayStrings(v.Index(i))
		}
	}
}

// printEvent prints one decision; every value that may come from tool input is in the display
// form of redaction point R7, and --json leaves out the local-only members.
func printEvent(w io.Writer, e schema.Event, asJSON bool) {
	if asJSON {
		e.Local = nil
		displayStrings(reflect.ValueOf(&e))
		b, _ := json.Marshal(e)
		_, _ = fmt.Fprintf(w, "%s\n", b)
		return
	}
	ts, _ := time.Parse(time.RFC3339Nano, e.TS)
	_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", ts.UTC().Format("2006-01-02 15:04:05"), report.Display(e.Client),
		strings.ToUpper(report.Display(e.Decision)), report.Display(e.RuleID), report.Display(cmp.Or(e.Summary, e.Kind)), report.Display(e.Reason))
}

// followLog polls the daily file cur from off every followInterval without the lock and emits each
// new complete line, moving on to a newer daily file when one appears; with no cur it starts at the
// first available file. Unreadable lines, and a file that lost lines already read, are reported on stderr. It
// returns when ctx ends or the log cannot be read. It does not verify the chain; --verify does.
func followLog(ctx context.Context, dev logDevice, cur string, off int64, stderr io.Writer, emit func(schema.Event)) int {
	code := ExitOK
	shortened := func() {
		_, _ = fmt.Fprintln(stderr, "secruna guard log: records were removed from the event log while following; run secruna guard log --verify")
		code = ExitFindings
	}
	for {
		if dev.Sleep(ctx, followInterval) != nil {
			return code
		}
		files, err := report.DayFiles(dev.Home)
		if err != nil {
			return logUnreadable(stderr)
		}
		if off > 0 && !slices.Contains(files, cur) {
			shortened()
			off = 0
		}
		for _, name := range files {
			if name < cur {
				continue
			}
			if name != cur {
				cur, off = name, 0
			}
			from, read, err := followFile(filepath.Join(dev.Home, "events", name), off, emit)
			if err != nil {
				return logUnreadable(stderr)
			}
			if from < off {
				shortened()
			}
			code = max(code, reportUnreadable(stderr, read.Unreadable))
			off = from + read.End // a line still being written waits for the next poll
		}
	}
}

// followFile emits the records of the file at path from off, restarting when it is shorter than
// off, and returns the position it started at. Restarting may repeat surviving records.
func followFile(path string, off int64, emit func(schema.Event)) (int64, report.Scanned, error) {
	fh, err := os.Open(path) //nolint:gosec // G304: a daily file of the log.
	if err != nil {
		return 0, report.Scanned{}, err
	}
	defer func() { _ = fh.Close() }()
	fi, err := fh.Stat()
	if err != nil {
		return 0, report.Scanned{}, err
	}
	from := off
	if fi.Size() < off {
		from = 0
	}
	read, err := report.Scan(io.NewSectionReader(fh, from, fi.Size()-from), emit)
	return from, read, err
}

// reportDevice is what guard report reads from the machine.
type reportDevice struct {
	Home   string
	Now    func() time.Time
	Policy func(context.Context) devicePolicy
}

// devicePolicy is the current effective policy of the device; the zero value is one that cannot be read.
type devicePolicy struct {
	Name, Hash string   // the name that guard status shows, and the policy_hash
	Rules      []string // the qualified rule ids
}

// newGuardReport returns the report subcommand of the guard command (guard-runtime §13.3).
func newGuardReport(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return guardReportCommand(ctx, stdout, stderr, code, func() (reportDevice, error) {
		home, err := guardHome(tty.System(nil, nil).Getenv)
		userHome, uerr := os.UserHomeDir()
		cwd, cerr := os.Getwd()
		dev := explainDevice{
			Home: home, UserHome: userHome, Cwd: cwd, SystemPath: systemPolicyPath(), OS: runtime.GOOS,
			Version: cmp.Or(b.Version, "0.0.0-dev"), Now: time.Now,
		}
		return reportDevice{Home: home, Now: time.Now, Policy: func(ctx context.Context) devicePolicy { return reportPolicy(ctx, dev) }},
			errors.Join(err, uerr, cerr)
	})
}

// reportPolicy returns the effective policy as guard explain compiles it for the repository of the
// working directory. It reads only local files; nothing is fetched.
func reportPolicy(ctx context.Context, dev explainDevice) devicePolicy {
	root := filepath.FromSlash(cmp.Or(action.RepoIdentity(dev.Cwd).Root, filepath.ToSlash(dev.Cwd)))
	c, err := explainPolicy(ctx, guardExplainOptions{}, dev, root, dev.Now())
	if err != nil {
		return devicePolicy{}
	}
	p := devicePolicy{Name: statusPolicy(ctx, dev.Home).Name, Hash: c.PolicyHash, Rules: []string{}}
	for _, l := range c.Layers {
		for _, r := range l.Rules {
			p.Rules = append(p.Rules, r.ID)
		}
	}
	return p
}

// guardReportCommand builds the command with the device that device returns.
func guardReportCommand(ctx context.Context, stdout, stderr io.Writer, code *int, device func() (reportDevice, error)) *cobra.Command {
	var since, until, format string
	c := &cobra.Command{
		Use:   "report [--since 7d] [--until …] [--format table|md|json]",
		Short: "Summarise the local event log: decisions, Ask per day, top actions and suggestions",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			*code = guardReport(ctx, device, since, until, format, stdout, stderr)
			return nil
		},
	}
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	c.Flags().StringVar(&since, "since", "7d", "Start of the period, in the forms of guard log --since")
	c.Flags().StringVar(&until, "until", "", "End of the period, not included (default: now)")
	c.Flags().StringVar(&format, "format", "table", "table, md or json")
	return c
}

func guardReport(ctx context.Context, device func() (reportDevice, error), since, until, format string, stdout, stderr io.Writer) int {
	dev, err := device()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard report: no home directory")
		return ExitInternal
	}
	now := dev.Now()
	from, serr := parseWhen(since, now)
	to, uerr := parseWhen(cmp.Or(until, "0s"), now)
	if serr != nil || uerr != nil || !from.Before(to) || !slices.Contains([]string{"table", "md", "json"}, format) {
		_, _ = fmt.Fprintf(stderr, "secruna guard report: %v; --since must be before --until; --format takes table, md or json\n", errWhen)
		return ExitUsage
	}
	p := dev.Policy(ctx)
	r, err := report.FromLog(ctx, dev.Home, report.Options{Since: from, Until: to, Rules: p.Rules, Policy: p.Name, PolicyHash: p.Hash})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard report: the event log cannot be read")
		return ExitInternal
	}
	out, err := r.Render(format)
	if err != nil {
		return ExitInternal
	}
	_, _ = stdout.Write(out)
	if r.Unreadable > 0 {
		return ExitFindings
	}
	return ExitOK
}
