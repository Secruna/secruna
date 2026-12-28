// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// RunFacts are the facts of one run that differ between runs on the same
// tree (scan-engine §5.7). The caller reads them from engine.Start and
// its Clock; nothing here reads the clock.
type RunFacts struct {
	Deterministic bool      // --deterministic
	StartedAt     time.Time // engine.Start.At
	FinishedAt    time.Time // a second reading of the same Clock
	Today         string    // the --today value; "" when the date came from the clock
}

// timestampLayout is the timestamp of conventions: UTC, milliseconds.
const timestampLayout = "2006-01-02T15:04:05.000Z"

const absoluteStart = `(?:[A-Za-z]:[\\/]|\\\\|/)`

// absolutePath recognises host paths without consulting the host OS or a
// directory allow-list. Group 2 includes enclosing quotes when present, so
// spaces inside a quoted path do not leave a machine-specific suffix behind.
// The boundary excludes relative/logical paths such as dir/file and ~/file;
// a path joined to a one-letter option (-I/usr/include) starts there.
var absolutePath = regexp.MustCompile(`((?:^|[^\pL\pN_./\\~$-])(?:-\pL)?)("` + absoluteStart + `[^\"]*"?|'` + absoluteStart + `[^']*'?|` + "`" + absoluteStart + "[^`]*`?" + `|` + absoluteStart + `[^\s"'` + "`" + `()<>\[\]{},;]*)`)

func deterministicMessage(message, key string) string {
	var out strings.Builder
	last := 0

	for _, match := range absolutePath.FindAllStringSubmatchIndex(message, -1) {
		start, end := match[4], match[5]
		candidate := message[start:end]
		before := message[:start]

		// An HTTP URL is not a host filesystem path.
		if strings.HasSuffix(before, "https:") || strings.HasSuffix(before, "http:") {
			continue
		}

		quoted := strings.ContainsRune("\"'`", rune(candidate[0]))
		path := candidate
		if quoted {
			path = strings.TrimSuffix(candidate[1:], candidate[:1])
		}

		// A slash-prefixed string is ambiguous in prose. Preserve a labelled
		// key only when it agrees with the diagnostic's structured JSON pointer;
		// the same string elsewhere is still treated as a potential host path.
		words := strings.Fields(before)
		if path == key && len(words) > 0 && words[len(words)-1] == "key" {
			continue
		}

		out.WriteString(message[last:start])
		if quoted {
			out.WriteByte(candidate[0])
		}

		out.WriteString("<absolute path>")
		if quoted && len(candidate) > 1 && candidate[len(candidate)-1] == candidate[0] {
			out.WriteByte(candidate[0])
		}

		last = end
	}

	out.WriteString(message[last:])

	return out.String()
}

// Finish applies scan-engine §5.7 to an assembled result and appends the
// flags it records to run.flags (--deterministic, --today=YYYY-MM-DD; each
// once). The caller's flags keep their order. With Deterministic it omits
// run.started_at, run.finished_at, run.duration_ms, run.host, run.roots,
// run.os and units[].root, replaces absolute paths in diagnostic messages and
// in flag values and sets run.deterministic; without it, it writes the start,
// end and duration. Findings, evidence and not_assessed keep their text:
// Assemble has replaced the host roots of the run, and any other path there
// was read from the scanned files. It fails closed: an unreadable result, a
// malformed Today, or, without Deterministic, a zero start or an end before
// the start is an error wrapping ErrInvalid and no result.
func Finish(res schema.Result, f RunFacts) (schema.Result, error) {
	var run map[string]json.RawMessage
	if err := json.Unmarshal(res.Run, &run); err != nil {
		return schema.Result{}, fmt.Errorf("%w: run: %w", ErrInvalid, err)
	}

	if run == nil {
		return schema.Result{}, fmt.Errorf("%w: run is null", ErrInvalid)
	}

	var flags []string
	if raw, ok := run["flags"]; ok {
		if err := json.Unmarshal(raw, &flags); err != nil {
			return schema.Result{}, fmt.Errorf("%w: run.flags: %w", ErrInvalid, err)
		}
	}

	flags = slices.Clone(flags)

	if f.Deterministic {
		// A flag value that names a host path would differ between checkouts.
		for i, flag := range flags {
			flags[i] = deterministicMessage(flag, "")
		}

		if !slices.Contains(flags, "--deterministic") {
			flags = append(flags, "--deterministic")
		}
	}

	if f.Today != "" {
		if d, err := time.Parse(time.DateOnly, f.Today); err != nil || d.Format(time.DateOnly) != f.Today {
			return schema.Result{}, fmt.Errorf("%w: --today is not a date YYYY-MM-DD", ErrInvalid)
		}

		if !slices.Contains(flags, "--today="+f.Today) {
			flags = append(flags, "--today="+f.Today)
		}
	}

	set := map[string]any{"flags": append([]string{}, flags...), "deterministic": f.Deterministic}

	if f.Deterministic {
		// run.os is optional: without it a repository-scope result is the
		// same on Linux, macOS and Windows (scan-engine §5.7).
		for _, k := range []string{"started_at", "finished_at", "duration_ms", "host", "roots", "os"} {
			delete(run, k)
		}

		units, err := withoutUnitRoots(res.Units)
		if err != nil {
			return schema.Result{}, err
		}

		res.Units = units

		res.Diagnostics = slices.Clone(res.Diagnostics)
		for i := range res.Diagnostics {
			d := &res.Diagnostics[i]
			d.Message = deterministicMessage(d.Message, d.Key)
		}

		slices.SortFunc(res.Diagnostics, compareDiagnostic)
	} else {
		if f.StartedAt.IsZero() || f.FinishedAt.Before(f.StartedAt) {
			return schema.Result{}, fmt.Errorf("%w: run start and end are missing or out of order", ErrInvalid)
		}

		set["started_at"] = f.StartedAt.UTC().Format(timestampLayout)
		set["finished_at"] = f.FinishedAt.UTC().Format(timestampLayout)
		set["duration_ms"] = f.FinishedAt.Sub(f.StartedAt).Milliseconds()
	}

	for k, v := range set {
		b, err := json.Marshal(v)
		if err != nil {
			return schema.Result{}, fmt.Errorf("%w: run.%s: %w", ErrInvalid, k, err)
		}

		run[k] = b
	}

	b, err := json.Marshal(run)
	if err != nil {
		return schema.Result{}, fmt.Errorf("%w: run: %w", ErrInvalid, err)
	}

	res.Run = b

	return res, nil
}

// withoutUnitRoots returns the units member without units[].root.
func withoutUnitRoots(raw json.RawMessage) (json.RawMessage, error) {
	var units []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &units); err != nil {
		return nil, fmt.Errorf("%w: units: %w", ErrInvalid, err)
	}

	for _, u := range units {
		delete(u, "root")
	}

	if units == nil {
		units = []map[string]json.RawMessage{}
	}

	b, err := json.Marshal(units)
	if err != nil {
		return nil, fmt.Errorf("%w: units: %w", ErrInvalid, err)
	}

	return b, nil
}
