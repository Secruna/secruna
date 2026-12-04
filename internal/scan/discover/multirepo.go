// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Bounds of --max-depth (scan-engine §2.6 item 2).
const (
	DefaultMaxDepth = 3
	MaxMaxDepth     = 10
)

// maxWalkers is the upper bound of units walked at a time (scan-engine §1.2 item 1).
const maxWalkers = 8

// ErrUsage marks a usage error of multi-repository discovery.
// Its texts never echo the argument.
var ErrUsage = errors.New("discover: usage error")

// DiagDuplicateUnitID is the warning for a second root with one unit id
// (scan-engine §2.6 item 3).
const DiagDuplicateUnitID = "duplicate_unit_id"

// NoConfigurationMessage is the text of ux §2.2 for a PATH with no work
// tree and no discovery file.
const NoConfigurationMessage = "No agent configuration found."

// MultiConfig configures Discover.
type MultiConfig struct {
	// MaxDepth is --max-depth, from 1 to MaxMaxDepth. It has no hidden
	// default: the caller passes DefaultMaxDepth when the flag is absent,
	// and any other value, 0 included, is a usage error.
	MaxDepth int
	// Walker looks for discovery files under a PATH without a work tree;
	// nil means a Walker with the built-in candidate table.
	Walker *Walker

	maxEntries int // tests lower the search limit; 0 means MaxWalkEntries
}

// UnitDiagnostic is a diagnostic of discovery. It never carries an absolute
// path: Path is relative to the searched PATH.
type UnitDiagnostic struct {
	Code string `json:"code"`
	// Unit is the unit id the diagnostic belongs to, if any.
	Unit string `json:"unit,omitempty"`
	// Path is a directory relative to the PATH, with / separators.
	Path string `json:"path,omitempty"`
	// Detail is the unsuffixed id of duplicate_unit_id, or the limit of
	// walk_limit_reached.
	Detail string `json:"detail,omitempty"`
}

// Discovery is the outcome of Discover.
type Discovery struct {
	// Units are de-duplicated by root and sorted by unit id, then root. A
	// unit with an empty GitDir is a PATH without a work tree that holds
	// discovery files; it has no git state to read.
	Units []Unit
	// Diagnostics are in PATH order, then in unit order.
	Diagnostics []UnitDiagnostic
	// Complete is false when a walk limit stopped the search or the walk of
	// a PATH without a work tree: Units may then lack units that exist, and
	// the run is to be reported incomplete (run.complete false).
	Complete bool
	// NoConfiguration is true when discovery found no work tree or discovery
	// file and produced no diagnostics. It does not set a command's exit code.
	NoConfiguration bool
}

// Message returns the line of ux §2.2 for a discovery that found nothing
// ("No agent configuration found."), and "" for any other discovery.
func (d Discovery) Message() string {
	if d.NoConfiguration {
		return NoConfigurationMessage
	}
	return ""
}

// CheckMaxDepth accepts --max-depth from 1 to MaxMaxDepth; anything else
// wraps ErrUsage. §2.6 names only the default and the maximum; 0 is refused
// because the search always reads the children of the PATH (depth 1), so a
// depth of 0 could not be honoured.
func CheckMaxDepth(n int) error {
	if n < 1 || n > MaxMaxDepth {
		return fmt.Errorf("%w: --max-depth takes a number from 1 to %d", ErrUsage, MaxMaxDepth)
	}
	return nil
}

// Discover finds the units of the PATHs (scan-engine §2.6): a PATH inside
// a work tree is that work tree's unit; any other PATH is searched
// breadth-first to MaxDepth for directories holding .git, skipping the
// directory names of §2.5 step 4 and never entering a found unit except for
// its submodules within the depth. A PATH without a work tree that holds a
// discovery file is one unit local/<basename>. Units are de-duplicated by
// the real path of the root and sorted by id, then root; repeated ids get
// the suffixes #2, #3 with duplicate_unit_id. git is never run.
func Discover(ctx context.Context, paths []string, cfg MultiConfig) (Discovery, error) {
	if err := CheckMaxDepth(cfg.MaxDepth); err != nil {
		return Discovery{}, err
	}
	if len(paths) == 0 {
		return Discovery{}, fmt.Errorf("%w: no PATH", ErrUsage)
	}
	d := Discovery{Units: []Unit{}, Diagnostics: []UnitDiagnostic{}}
	for _, p := range paths {
		u, err := Resolve(ctx, p)
		switch {
		case err == nil:
			d.Units = append(d.Units, u)
			continue
		case !errors.Is(err, ErrNoUnit):
			return Discovery{}, err
		}
		found, err := searchPath(ctx, p, cfg, &d.Diagnostics)
		if err != nil {
			return Discovery{}, err
		}
		d.Units = append(d.Units, found...)
	}
	units, err := dedupe(d.Units)
	if err != nil {
		return Discovery{}, err
	}
	d.Units = units
	d.Diagnostics = append(d.Diagnostics, suffixDuplicates(d.Units)...)
	d.Complete = !slices.ContainsFunc(d.Diagnostics, func(x UnitDiagnostic) bool { return x.Code == DiagWalkLimitReached })
	d.NoConfiguration = len(d.Units) == 0 && len(d.Diagnostics) == 0
	return d, nil
}

// searchPath searches one PATH that is not inside a work tree. When it holds
// no work tree, a discovery file directly under it makes it a unit.
func searchPath(ctx context.Context, p string, cfg MultiConfig, diags *[]UnitDiagnostic) ([]Unit, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, fmt.Errorf("discover: absolute path: %w", err)
	}
	start, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("discover: resolve PATH: %w", err)
	}
	diagStart := len(*diags)
	limit := MaxWalkEntries
	if cfg.maxEntries > 0 {
		limit = cfg.maxEntries
	}
	units, err := search(ctx, start, cfg.MaxDepth, limit, diags)
	if err != nil || len(units) > 0 {
		return units, err
	}
	w := cfg.Walker
	if w == nil {
		if w, err = NewWalker(WalkConfig{}); err != nil {
			return nil, err
		}
	}
	u := Unit{ID: "local/" + filepath.Base(start), Root: start}
	res, err := w.Walk(ctx, u)
	if err != nil {
		return nil, err
	}
	for _, diagnostic := range res.Diagnostics {
		d := UnitDiagnostic{Code: diagnostic.Code, Path: diagnostic.Path, Detail: diagnostic.Detail}
		// Search and fallback can encounter the same unreadable directory.
		if !slices.Contains((*diags)[diagStart:], d) {
			*diags = append(*diags, d)
		}
	}
	if len(res.Files) == 0 && res.Complete && len(res.Diagnostics) == 0 {
		return nil, nil
	}
	return []Unit{u}, nil
}

// search is the breadth-first search of §2.6 item 2. Directories are read
// in byte order of their names; symbolic links are never followed.
func search(ctx context.Context, start string, maxDepth, maxEntries int, diags *[]UnitDiagnostic) ([]Unit, error) {
	type item struct {
		dir   string
		depth int
	}
	var units []Unit
	queue := []item{{start, 0}}
	entries := 0
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		it := queue[0]
		queue = queue[1:]
		ents, err := os.ReadDir(it.dir) // sorted by name
		if errors.Is(err, fs.ErrPermission) {
			*diags = append(*diags, UnitDiagnostic{Code: DiagPermissionDenied, Path: relTo(start, it.dir)})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("discover: read directory: %w", err)
		}
		if entries += len(ents); entries > maxEntries {
			*diags = append(*diags, UnitDiagnostic{Code: DiagWalkLimitReached, Path: relTo(start, it.dir), Detail: "entries"})
			return units, nil
		}
		for _, e := range ents {
			name := e.Name()
			if !e.Type().IsDir() || name == ".git" || isSkipName(name) {
				continue
			}
			dir := filepath.Join(it.dir, name)
			if name == "env" && fileExists(filepath.Join(dir, "pyvenv.cfg")) {
				continue
			}
			found, err := unitsAt(dir, it.depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			if found != nil {
				units = append(units, found...)
			} else if it.depth+1 < maxDepth {
				queue = append(queue, item{dir, it.depth + 1})
			}
		}
	}
	return units, nil
}

// unitsAt returns nil when dir holds no .git; otherwise the unit at dir and,
// recursively, its submodule units that lie within maxDepth.
func unitsAt(dir string, depth, maxDepth int) ([]Unit, error) {
	gitDir, found, err := findGitDir(dir)
	if err != nil || !found {
		return nil, err
	}
	u, err := newUnit(dir, gitDir, dir)
	if err != nil {
		return nil, err
	}
	units := []Unit{u}
	for _, sub := range submodulePaths(dir) {
		subDepth := depth + strings.Count(sub, "/") + 1
		if subDepth > maxDepth {
			continue
		}
		subDir := filepath.Join(dir, filepath.FromSlash(sub))
		if resolved, err := filepath.EvalSymlinks(subDir); err != nil || !isUnder(dir, resolved) {
			continue
		}
		more, err := unitsAt(subDir, subDepth, maxDepth)
		if err != nil {
			return nil, err
		}
		units = append(units, more...)
	}
	return units, nil
}

// submodulePaths returns the path values of <root>/.gitmodules that are
// local, cleaned and /-separated. An absent or unreadable file yields none.
func submodulePaths(root string) []string {
	data, err := readLimited(filepath.Join(root, ".gitmodules"), maxGitConfigBytes)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxGitConfigBytes)
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "path") {
			continue
		}
		p := filepath.Clean(filepath.FromSlash(configValue(value)))
		if p != "." && filepath.IsLocal(p) {
			out = append(out, filepath.ToSlash(p))
		}
	}
	sort.Strings(out)
	return out
}

func isUnder(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func relTo(base, p string) string {
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

// dedupe keeps one unit per real root path, preferring the whole work tree
// (empty Path), and sorts by unit id, then root, then Path.
func dedupe(units []Unit) ([]Unit, error) {
	for i := range units {
		resolved, err := filepath.EvalSymlinks(units[i].Root)
		if err != nil {
			return nil, fmt.Errorf("discover: resolve unit root: %w", err)
		}
		units[i].Root = resolved
	}
	sort.SliceStable(units, func(i, j int) bool {
		a, b := units[i], units[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Root != b.Root {
			return a.Root < b.Root
		}
		return a.Path < b.Path
	})
	seen := map[string]bool{}
	out := []Unit{}
	for _, u := range units {
		if !seen[u.Root] {
			seen[u.Root] = true
			out = append(out, u)
		}
	}
	return out, nil
}

// suffixDuplicates gives the second and later roots of one id the suffixes
// #2, #3 in root order (units are sorted) and returns one warning for each.
func suffixDuplicates(units []Unit) []UnitDiagnostic {
	var diags []UnitDiagnostic
	n, prev := 0, ""
	for i := range units {
		id := units[i].ID
		if i > 0 && id == prev {
			n++
		} else {
			n, prev = 1, id
		}
		if n > 1 {
			units[i].ID = id + "#" + strconv.Itoa(n)
			diags = append(diags, UnitDiagnostic{Code: DiagDuplicateUnitID, Unit: units[i].ID, Detail: id})
		}
	}
	return diags
}

// WalkConcurrency is the number of units walked at a time: min(GOMAXPROCS, 8)
// (scan-engine §1.2 item 1).
func WalkConcurrency() int {
	return max(1, min(runtime.GOMAXPROCS(0), maxWalkers))
}

// WalkUnits runs walk for every unit, at most WalkConcurrency at a time. The
// results are in unit order; on failure the error of the first failing unit
// in unit order is returned and no result.
func WalkUnits(ctx context.Context, units []Unit, walk func(context.Context, Unit) (WalkResult, error)) ([]WalkResult, error) {
	results := make([]WalkResult, len(units))
	errs := make([]error, len(units))
	sem := make(chan struct{}, WalkConcurrency())
	var wg sync.WaitGroup
	for i, u := range units {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := ctx.Err(); err != nil {
				errs[i] = err
				return
			}
			results[i], errs[i] = walk(ctx, u)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("discover: walk unit %s: %w", units[i].ID, err)
		}
	}
	return results, nil
}
